use super::*;
use crate::optimize::OptimizeConfig;

fn test_connection() -> QuicFuscateConnection {
    test_connection_with(StealthConfig::default())
}

fn test_connection_with(stealth: StealthConfig) -> QuicFuscateConnection {
    let pair = crate::transport::connection::bench_paired_1rtt_connections();
    wrap_test_connection(
        pair.client,
        "127.0.0.1:29101".parse().unwrap(),
        "127.0.0.1:29102".parse().unwrap(),
        stealth,
    )
}

fn wrap_test_connection(
    conn: crate::transport::connection::Connection,
    local_addr: std::net::SocketAddr,
    peer_addr: std::net::SocketAddr,
    stealth: StealthConfig,
) -> QuicFuscateConnection {
    wrap_test_connection_in_pool(conn, local_addr, peer_addr, stealth, test_packet_pool())
}

fn test_packet_pool() -> Arc<OptimizationManager> {
    Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default()))
}

fn wrap_test_connection_in_pool(
    conn: crate::transport::connection::Connection,
    local_addr: std::net::SocketAddr,
    peer_addr: std::net::SocketAddr,
    stealth: StealthConfig,
    optimization_manager: Arc<OptimizationManager>,
) -> QuicFuscateConnection {
    let stealth_manager = Arc::new(StealthManager::new(
        stealth,
        Arc::clone(&optimization_manager),
        Arc::new(CryptoManager::new()),
    ));
    QuicFuscateConnection::new(ConnectionParams {
        clock: crate::time_source::ProtocolClock::default(),
        conn: Box::new(conn),
        local_addr,
        peer_addr,
        host_header: String::new(),
        sni_host: None,
        qkey_auth_token_hex: None,
        stealth_manager,
        optimization_manager,
        fec_config: FecConfig::default(),
        tunnel_ingress_normalizer: PacketNormalizer::new(OsFingerprintProfile::Disabled),
        private_packet_protection_mode: qf_crypto::PacketProtectionMode::Auto,
        private_packet_protection_family: None,
        private_protocol_shape: crate::qftls::PrivateProtocolShape::canonical(),
    })
    .expect("test core TLS connection")
}

#[test]
fn server_constructor_rejects_missing_or_inconsistent_handshake_cids() {
    let scid = crate::transport::ConnectionId::from_ref(b"server-cid");
    let initial = crate::transport::ConnectionId::from_ref(b"initial-cid");
    let original = crate::transport::ConnectionId::from_ref(b"original-cid");
    let other_retry = crate::transport::ConnectionId::from_ref(b"other-retry");
    let empty = crate::transport::ConnectionId::default();
    let local = "127.0.0.1:29102".parse().unwrap();
    let peer = "127.0.0.1:29101".parse().unwrap();
    for (key, original, retry) in [
        (None, None, None),
        (Some(&initial), Some(&empty), None),
        (Some(&initial), None, Some(&initial)),
        (Some(&initial), Some(&original), Some(&other_retry)),
        (Some(&initial), Some(&original), Some(&empty)),
    ] {
        let mut config =
            crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
        assert!(QuicFuscateConnection::new_server_with_runtime_and_clock_and_original(
            &scid,
            key,
            original,
            retry,
            local,
            peer,
            &mut config,
            StealthConfig::default(),
            FecConfig::default(),
            test_packet_pool(),
            None,
            crate::time_source::ProtocolClock::default(),
        )
        .is_err());
    }
}

#[test]
fn invalid_tls_provider_budget_rejects_client_and_server_construction() {
    let local = "127.0.0.1:29101".parse().unwrap();
    let peer = "127.0.0.1:29102".parse().unwrap();
    let runtime_owner = Arc::new(StealthRuntimeOwner::new());
    let mut client_config =
        crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
    client_config.set_max_send_udp_payload_size(1199);
    assert!(matches!(
        QuicFuscateConnection::new_client_with_runtime(
            "localhost",
            local,
            peer,
            client_config,
            StealthConfig::default(),
            FecConfig::default(),
            test_packet_pool(),
            None,
            None,
            false,
            Some(Arc::clone(&runtime_owner)),
            None,
        ),
        Err(crate::error::ConnectionError::InvalidState)
    ));
    assert_eq!(Arc::strong_count(&runtime_owner), 1);

    let mut server_config =
        crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
    server_config.set_max_send_udp_payload_size(1199);
    let scid = crate::transport::ConnectionId::from_ref(b"server-cid");
    let original = crate::transport::ConnectionId::from_ref(b"original-cid");
    assert!(matches!(
        QuicFuscateConnection::new_server_with_runtime_and_clock_and_original(
            &scid,
            Some(&original),
            Some(&original),
            None,
            peer,
            local,
            &mut server_config,
            StealthConfig::default(),
            FecConfig::default(),
            test_packet_pool(),
            Some(Arc::clone(&runtime_owner)),
            crate::time_source::ProtocolClock::default(),
        ),
        Err(crate::error::ConnectionError::InvalidState)
    ));
    assert_eq!(Arc::strong_count(&runtime_owner), 1);
}

#[test]
fn invalid_ech_configuration_rejects_client_after_provider_creation() {
    let local = "127.0.0.1:29101".parse().unwrap();
    let peer = "127.0.0.1:29102".parse().unwrap();
    let mut config =
        crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION).unwrap();
    config.ech_config_list = Some(vec![0, 1, 2]);
    assert!(matches!(
        QuicFuscateConnection::new_client(
            "localhost",
            local,
            peer,
            config,
            StealthConfig::default(),
            FecConfig::default(),
            test_packet_pool(),
            None,
            None,
            false,
        ),
        Err(crate::error::ConnectionError::TlsError(message))
            if message.contains("ECHConfigList rejected")
    ));
}

fn test_tls_connection_pair(
    client_stealth: StealthConfig,
    server_stealth: StealthConfig,
) -> (QuicFuscateConnection, QuicFuscateConnection) {
    test_tls_connection_pair_with(
        client_stealth,
        server_stealth,
        test_packet_pool(),
        std::thread::sleep,
    )
}

/// `wait` lets time pass on the clock that both connections read.
fn test_tls_connection_pair_with(
    client_stealth: StealthConfig,
    server_stealth: StealthConfig,
    optimization_manager: Arc<OptimizationManager>,
    wait: impl Fn(std::time::Duration),
) -> (QuicFuscateConnection, QuicFuscateConnection) {
    let (mut client, mut server) =
        fresh_connection_pair(client_stealth, server_stealth, optimization_manager);
    let client_to_server =
        crate::transport::RecvInfo { from: client.local_addr, to: server.local_addr, ecn: None };
    let server_to_client =
        crate::transport::RecvInfo { from: server.local_addr, to: client.local_addr, ecn: None };
    let mut packet = [0u8; 2048];
    for _ in 0..64 {
        let mut progressed = false;
        match client.conn.send(&mut packet) {
            Ok((length, _)) => {
                server
                    .conn
                    .recv(&mut packet[..length], &client_to_server)
                    .expect("deliver client TLS flight");
                progressed = true;
            }
            Err(crate::error::ConnectionError::Done) => {}
            Err(error) => panic!("client TLS transport send failed: {error}"),
        }
        match server.conn.send(&mut packet) {
            Ok((length, _)) => {
                client
                    .conn
                    .recv(&mut packet[..length], &server_to_client)
                    .expect("deliver server TLS flight");
                progressed = true;
            }
            Err(crate::error::ConnectionError::Done) => {}
            Err(error) => panic!("server TLS transport send failed: {error}"),
        }
        if client.conn.tls_handshake_complete() && server.conn.tls_handshake_complete() {
            return (client, server);
        }
        if !progressed {
            wait(std::time::Duration::from_millis(1));
        }
    }
    panic!("real QUIC/TLS handshake did not complete within the bounded packet pump");
}

/// Both ends before the first packet.
fn fresh_connection_pair(
    client_stealth: StealthConfig,
    server_stealth: StealthConfig,
    optimization_manager: Arc<OptimizationManager>,
) -> (QuicFuscateConnection, QuicFuscateConnection) {
    let client_addr = "127.0.0.1:29101".parse().unwrap();
    let server_addr = "127.0.0.1:29102".parse().unwrap();
    let client_scid = b"core-client-scid";
    let server_scid = b"core-server-scid";
    let mut client_config =
        crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION)
            .expect("client transport config");
    client_config.verify_peer = false;
    let mut server_config =
        crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION)
            .expect("server transport config");
    server_config.verify_peer = false;

    let mut client_transport = crate::transport::Connection::new_client(
        client_scid,
        client_addr,
        server_addr,
        client_config,
    )
    .expect("client transport");
    client_transport.set_initial_dcid(crate::transport::ConnectionId::from_ref(server_scid));
    let mut server_transport = crate::transport::packet::accept(
        server_scid,
        Some(server_scid),
        server_addr,
        client_addr,
        &mut server_config,
    )
    .expect("accept server transport");
    server_transport.set_destination_cid(crate::transport::ConnectionId::from_ref(client_scid));

    let client = wrap_test_connection_in_pool(
        client_transport,
        client_addr,
        server_addr,
        client_stealth,
        Arc::clone(&optimization_manager),
    );
    let server = wrap_test_connection_in_pool(
        server_transport,
        server_addr,
        client_addr,
        server_stealth,
        optimization_manager,
    );
    (client, server)
}

#[test]
fn core_emits_protected_crypto_close() {
    let (mut sender, mut receiver) =
        test_tls_connection_pair(StealthConfig::default(), StealthConfig::default());
    let mut packet = [0u8; 2048];
    assert_eq!(
        receiver.conn.process_crypto_frame(
            qf_transport_types::QuicEncryptionLevel::Application,
            65_536,
            std::borrow::Cow::Borrowed(b"x"),
        ),
        Err(crate::error::ConnectionError::CryptoBufferExceeded)
    );
    let frame = crate::transport::Frame::HandshakeDone;
    let length = sender
        .conn
        .send_test_short_frame(&mut packet, &frame)
        .expect("seal protected invalid frame");
    assert_eq!(
        receiver.recv_on_path_mut(&mut packet[..length], sender.local_addr, receiver.local_addr),
        Ok(length)
    );
    assert!(receiver.conn.is_closed());
    assert_eq!(
        receiver.conn.local_error(),
        Some(&crate::error::ConnectionError::CryptoBufferExceeded)
    );

    let close_length = receiver.send(&mut packet).expect("Core emits queued protected close");
    sender
        .conn
        .recv(
            &mut packet[..close_length],
            &crate::transport::RecvInfo {
                from: receiver.local_addr,
                to: sender.local_addr,
                ecn: None,
            },
        )
        .expect("peer opens Core close");
    assert!(matches!(
        sender.conn.remote_error(),
        Some(crate::error::ConnectionError::PeerConnectionClosed { error_code: 0x0d, .. })
    ));
}

#[test]
fn packets_after_a_terminal_tls_failure_are_ignored() {
    let mut receiver = test_connection();
    let result = receiver.conn.process_crypto_frame(
        qf_transport_types::QuicEncryptionLevel::Initial,
        0,
        std::borrow::Cow::Owned(vec![0xff; 64]),
    );
    assert!(matches!(result, Err(crate::error::ConnectionError::TlsError(_))));
    assert!(receiver.conn.is_closed());

    let mut probe = [0xA5u8; 32];
    assert_eq!(
        receiver.recv_on_path_mut(&mut probe, receiver.peer_addr, receiver.local_addr),
        Ok(probe.len())
    );
}

#[test]
fn only_the_peer_can_close_a_connection() {
    let (mut sender, mut receiver) =
        test_tls_connection_pair(StealthConfig::default(), StealthConfig::default());

    let mut probe = [0xA5u8; 32];
    assert_eq!(
        receiver.recv_on_path_mut(&mut probe, sender.local_addr, receiver.local_addr),
        Ok(probe.len())
    );
    assert!(!receiver.conn.is_closed());

    let mut packet = [0u8; 2048];
    let mut deliver = |frame, closed| {
        let length = sender.conn.send_test_short_frame(&mut packet, &frame).expect("seal frame");
        assert_eq!(
            receiver.recv_on_path_mut(
                &mut packet[..length],
                sender.local_addr,
                receiver.local_addr
            ),
            Ok(length)
        );
        assert_eq!(receiver.conn.is_closed(), closed);
    };
    deliver(crate::transport::Frame::Ping { mtu_probe: None }, false);
    // Only the peer can have sent it, so breaking the protocol closes the connection.
    deliver(crate::transport::Frame::HandshakeDone, true);
}

fn framed_tunnel_packet(packet: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(H3_TUNNEL_FRAME_HEADER_LEN + packet.len());
    frame.extend_from_slice(H3_TUNNEL_FRAME_MAGIC);
    frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    frame.extend_from_slice(packet);
    frame
}

fn fec_packet(id: u64, payload: &[u8], coefficients: Option<&[u8]>) -> FecPacket {
    let pool = crate::optimize::global_pool();
    let data = pool.alloc_from_slice(payload);
    let coeff_len = coefficients.map_or(0, <[u8]>::len);
    let coeffs = coefficients.map(|values| pool.alloc_from_slice(values));
    FecPacket::new(id, Some(data), payload.len(), coefficients.is_none(), coeffs, coeff_len, pool)
}

fn test_send_info() -> crate::transport::SendInfo {
    crate::transport::SendInfo {
        from: "127.0.0.1:29101".parse().unwrap(),
        to: "127.0.0.1:29102".parse().unwrap(),
        at: Instant::now(),
        congestion_controlled: true,
        path_control: false,
        bulk_only: false,
        fec: crate::transport::FecRole::None,
    }
}

#[test]
fn connection_stats_default_zeroed() {
    let stats = ConnectionStats::default();
    assert_eq!(stats.rtt, 0.0);
    assert_eq!(stats.loss_rate, 0.0);
    assert_eq!(stats.packets_sent, 0);
    assert_eq!(stats.packets_lost, 0);
    assert_eq!(stats.congestion_cwnd, 0);
    assert_eq!(stats.congestion_bytes_in_flight, 0);
    assert_eq!(stats.congestion_delivery_rate, 0);
    assert_eq!(stats.congestion_lost, 0);
    assert_eq!(stats.congestion_score, 0);
    assert_eq!(stats.congestion_sample_count(), 0);
}

#[test]
fn http3_waits_for_tls_completion_before_opening_control_streams() {
    let mut connection = test_connection();
    connection.conn.enable_tls("early-data-gate").expect("enable real TLS provider");

    assert!(!connection.conn.tls_handshake_complete());
    assert!(matches!(connection.init_http3(), Err(crate::transport::h3::Error::Done)));
    assert!(connection.h3_conn.is_none());
}

#[test]
fn early_h3_request_gets_425_before_masque_side_effects() {
    let (mut client, mut server) =
        test_tls_connection_pair(StealthConfig::performance(), StealthConfig::performance());
    let client_addr = "127.0.0.1:29101".parse().unwrap();
    let server_addr = "127.0.0.1:29102".parse().unwrap();
    client.init_http3().expect("client H3");
    server.init_http3().expect("server H3");
    let client_to_server =
        crate::transport::RecvInfo { from: client_addr, to: server_addr, ecn: None };
    let server_to_client =
        crate::transport::RecvInfo { from: server_addr, to: client_addr, ecn: None };
    let mut packet = [0u8; 2048];
    for _ in 0..8 {
        match server.conn.send(&mut packet) {
            Ok((length, _)) => {
                client
                    .conn
                    .recv(&mut packet[..length], &server_to_client)
                    .expect("deliver server settings");
            }
            Err(crate::error::ConnectionError::Done) => break,
            Err(error) => panic!("server settings send failed: {error}"),
        }
    }
    client.poll_http3().expect("consume server settings");

    client.host_header = "proxy.example.com".to_string();
    let stream_id = client.begin_masque_control_tunnel().expect("open CONNECT-IP request");
    client
        .http3_send_body_chunk(stream_id, b"replayable tunnel payload", true)
        .expect("queue request body");
    for _ in 0..16 {
        match client.conn.send(&mut packet) {
            Ok((length, _)) => {
                server
                    .conn
                    .recv(&mut packet[..length], &client_to_server)
                    .expect("deliver request stream");
            }
            Err(crate::error::ConnectionError::Done) => break,
            Err(error) => panic!("client transport send failed: {error}"),
        }
    }

    server.conn.record_zero_rtt_stream(stream_id);
    let mut early_body_delivered = false;
    server
        .poll_http3_with_headers(|_sid, _headers| {}, |_sid, _body| early_body_delivered = true)
        .expect("reject early H3 request");
    assert!(!early_body_delivered);
    assert!(server.masque_peer_flows.is_empty());
    assert!(!server.h3_tunnel_rx.contains_key(&stream_id));

    let mut response_packets = 0usize;
    for _ in 0..16 {
        match server.conn.send(&mut packet) {
            Ok((length, _)) => {
                client
                    .conn
                    .recv(&mut packet[..length], &server_to_client)
                    .expect("deliver early-data rejection");
                response_packets += 1;
            }
            Err(crate::error::ConnectionError::Done) => break,
            Err(error) => panic!("server transport send failed: {error}"),
        }
    }
    assert!(response_packets > 0);

    let mut status = None;
    client
        .poll_http3_with_headers(
            |sid, headers| {
                if sid == stream_id {
                    status = headers
                        .iter()
                        .find(|header| header.name() == b":status")
                        .and_then(|header| std::str::from_utf8(header.value()).ok())
                        .and_then(|value| value.parse::<u16>().ok());
                }
            },
            |_sid, _body| {},
        )
        .expect("poll rejection response");
    assert_eq!(status, Some(425));
}

#[test]
fn asymmetric_stealth_server_emits_no_raw_h3_cover_stream() {
    use crate::transport::connection::{bench_paired_1rtt_connections, BenchConnectionPair};

    let BenchConnectionPair { client, server, recv_info } = bench_paired_1rtt_connections();
    let wrap = |conn, local_addr, peer_addr, stealth_config| {
        let optimization_manager = test_packet_pool();
        let stealth_manager = Arc::new(StealthManager::new(
            stealth_config,
            Arc::clone(&optimization_manager),
            Arc::new(CryptoManager::new()),
        ));
        let mut fec_config = FecConfig::product_default();
        fec_config.apply_engine_mode(qf_engine_types::FecMode::Off);
        QuicFuscateConnection::new(ConnectionParams {
            clock: crate::time_source::ProtocolClock::default(),
            conn: Box::new(conn),
            local_addr,
            peer_addr,
            host_header: String::new(),
            sni_host: None,
            qkey_auth_token_hex: None,
            stealth_manager,
            optimization_manager,
            fec_config,
            tunnel_ingress_normalizer: PacketNormalizer::new(OsFingerprintProfile::Disabled),
            private_packet_protection_mode: qf_crypto::PacketProtectionMode::Auto,
            private_packet_protection_family: None,
            private_protocol_shape: crate::qftls::PrivateProtocolShape::canonical(),
        })
        .expect("test core TLS connection")
    };

    let mut server_config = StealthConfig::stealth();
    server_config.enable_timing_obfuscation = false;
    server_config.enable_traffic_padding = false;
    let mut server = wrap(server, recv_info.to, recv_info.from, server_config);
    let mut client = wrap(client, recv_info.from, recv_info.to, StealthConfig::performance());
    assert!(!server.conn.tls_handshake_complete());
    assert!(!client.conn.tls_handshake_complete());
    assert!(matches!(server.init_http3(), Err(crate::transport::h3::Error::Done)));
    assert!(matches!(client.init_http3(), Err(crate::transport::h3::Error::Done)));
    assert!(server.h3_conn.is_none());
    assert!(client.h3_conn.is_none());
    assert_eq!(client.conn.stream_readable_next(), None);
}

#[test]
fn masque_request_headers_bind_auth_and_connection_generation() {
    let mut connection = test_connection();
    connection.qkey_auth_token_hex =
        Some(qf_engine_types::QKeyToken::from("00112233445566778899aabbccddeeff"));
    connection.set_client_connection_generation(47);

    let headers = connection.build_masque_request_headers();

    // Auth, generation and the offer to receive in-QUIC FEC frames.
    assert_eq!(headers.len(), 3);
    assert!(QuicFuscateConnection::has_fec_support_header(&headers));
    assert!(headers.iter().any(|header| {
        header.name() == b"x-qf-auth" && header.value() == b"00112233445566778899aabbccddeeff"
    }));
    assert!(headers
        .iter()
        .any(|header| { header.name() == b"x-qf-generation" && header.value() == b"47" }));
}

#[test]
fn inner_tunnel_request_headers_carry_no_persona() {
    // TODO-1055: inner /tun streams never carry browser masquerade headers -
    // only pseudo and functional x-qf-* headers.
    let connection = test_connection_with(StealthConfig::stealth());
    assert!(
        connection.stealth_manager.get_http3_header_list("cdn.example.com", "/").is_some(),
        "stealth persona must produce header lists for outer hops"
    );

    let headers = connection.build_http3_request_headers(b"POST", "/tun", None);

    for header in &headers {
        let name = header.name();
        assert!(
            name.starts_with(b":") || name.starts_with(b"x-qf-"),
            "inner stream header must be pseudo or functional, got {:?}",
            String::from_utf8_lossy(name)
        );
    }
    assert!(headers.iter().all(|h| h.name() != b"user-agent"));
    assert!(headers.iter().any(|h| h.name() == b":method" && h.value() == b"POST"));
}

#[test]
fn outer_hop_request_headers_take_persona_and_rebuild_pseudo() {
    let connection = test_connection_with(StealthConfig::stealth());
    let persona = connection
        .stealth_manager
        .get_http3_header_list("cdn.example.com", "/assets")
        .expect("stealth persona header list");
    assert!(persona.iter().any(|h| h.name() == b"user-agent"));

    let headers = connection.build_http3_request_headers(b"GET", "/assets", Some(persona));

    // Persona regular headers ride the request...
    assert!(headers.iter().any(|h| h.name() == b"user-agent"));
    // ...but the request owns its pseudo headers (persona pseudo entries are stripped).
    for pseudo in [b":method".as_slice(), b":scheme", b":authority", b":path"] {
        assert_eq!(
            headers.iter().filter(|h| h.name() == pseudo).count(),
            1,
            "pseudo header {:?} must appear exactly once",
            String::from_utf8_lossy(pseudo)
        );
    }
    assert!(headers.iter().any(|h| h.name() == b":method" && h.value() == b"GET"));
    assert!(headers.iter().any(|h| h.name() == b":path" && h.value() == b"/assets"));
}

/// Send one outer request with a budget of `cap` bytes. Returns the UDP payload bytes that left
/// and the bytes that the budget paid.
fn outer_request_cost(cap: u64, connect_ip: bool) -> (u64, u64) {
    let mut pair = FecPair::new(StealthConfig::stealth());
    if connect_ip {
        pair.client
            .set_masque_datagram_cb(Arc::new(std::sync::Mutex::new(Box::new(|_: &[u8]| {}))));
    }
    pair.client.ensure_http3_initialized().expect("HTTP/3");
    pair.settle();
    // No packet sizes, so padding adds nothing.
    let budget = qf_stealth::WireBudget { cap_bytes_per_sec: cap, cap_bytes_per_burst: cap };
    let now = pair.client.clock.now();
    pair.client.conn.set_wire_ledger(Some(qf_stealth::BudgetLedger::new(budget, &[], now)));
    if connect_ip {
        pair.client.ensure_masque_tunnel().expect("CONNECT-IP").expect("tunnel stream");
    } else {
        pair.client.send_http3_request("/").expect("request");
    }
    let sent = FecPair::drain(&pair.time, &mut pair.client).iter().map(Vec::len).sum::<usize>();
    let ledger = pair.client.conn.wire_ledger_mut().expect("ledger");
    (sent as u64, cap - ledger.remaining(now))
}

#[test]
fn held_tunnel_packets_leave_together_and_in_order() {
    let mut pair = FecPair::new(StealthConfig::stealth());
    let sink: crate::core::DatagramHandler =
        Arc::new(std::sync::Mutex::new(Box::new(|_: &[u8]| {})));
    pair.client.set_masque_datagram_cb(sink);
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let store = Arc::clone(&received);
    pair.server.set_masque_datagram_cb(Arc::new(std::sync::Mutex::new(Box::new(
        move |packet: &[u8]| store.lock().unwrap().extend(packet.last().copied()),
    ))));
    pair.client.ensure_http3_initialized().expect("HTTP/3");
    pair.server.ensure_http3_initialized().expect("HTTP/3");
    pair.settle();
    let stream = pair.client.ensure_masque_tunnel().expect("CONNECT-IP").expect("tunnel stream");
    pair.settle();
    pair.server.poll_http3().expect("request");
    assert!(pair.server.accept_peer_masque_tunnel().expect("response"));
    pair.settle();
    pair.client.poll_http3().expect("response");

    let wire: Vec<_> = (1..=3u8)
        .map(|number| {
            let mut packet =
                vec![0x45, 0, 0, 29, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 0, 1, 2, 10, 0, 1, 1];
            packet.extend([0x30, 0x39, 0x30, 0x39, 0, 9, 0, 0, number]);
            pair.client.send_tunnel_packet(stream, &packet).expect("tunnel packet");
            FecPair::drain(&pair.time, &mut pair.client)
        })
        .collect();
    pair.server.hold_masque_datagrams(true);
    for index in [2, 0, 1] {
        pair.deliver(&wire[index]);
        pair.server.poll_http3().expect("poll");
    }
    assert!(received.lock().unwrap().is_empty(), "nothing leaves while it is held");
    pair.server.deliver_masque_datagrams();
    assert_eq!(*received.lock().unwrap(), [1, 2, 3]);
    // Later packets go their usual way again.
    pair.deliver(&wire[0]);
    pair.server.poll_http3().expect("poll");
    assert_eq!(received.lock().unwrap().len(), 3, "a duplicate is not delivered twice");
}

/// A packet that does not fit into a datagram travels on a stream. Once that was full, the client took it for an internal
/// error and ended the whole tunnel.
#[test]
fn a_full_tunnel_stream_lets_the_next_packet_wait() {
    let mut pair = FecPair::new(StealthConfig::stealth());
    pair.client.ensure_http3_initialized().expect("HTTP/3");
    pair.server.ensure_http3_initialized().expect("HTTP/3");
    pair.settle();
    let stream = pair.client.open_http3_stream_post("/tun").expect("tunnel stream");
    pair.settle();
    pair.server.poll_http3().expect("request");
    pair.client.apply_inner_mtu_ceiling(1280);
    let mut packet = vec![0u8; 1280];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&1280u16.to_be_bytes());
    packet[9] = 17;
    assert!(packet.len() > pair.client.effective_masque_mtu());

    let refused = (0..100_000).find_map(|_| pair.client.send_tunnel_packet(stream, &packet).err());
    assert!(matches!(refused, Some(crate::error::ConnectionError::DgramQueueFull)), "{refused:?}");

    // The server reads and grants more room.
    let mut accepted = false;
    for _ in 0..2_000 {
        pair.settle();
        pair.server.poll_http3().expect("poll");
        pair.settle();
        accepted = pair.client.send_tunnel_packet(stream, &packet).is_ok();
        if accepted {
            break;
        }
    }
    assert!(accepted, "the stream has room again");
}

#[test]
fn outer_hop_persona_header_delta_debits_wire_budget() {
    for connect_ip in [false, true] {
        let (bare, nothing) = outer_request_cost(0, connect_ip);
        let (dressed, paid) = outer_request_cost(10_000, connect_ip);
        assert_eq!(nothing, 0);
        assert!(paid > 50, "the request must carry browser headers, paid {paid}");
        assert_eq!(dressed - bare, paid, "persona header bytes must debit the shared ledger");
        // One byte less, and the request leaves bare instead of overdrawing.
        assert_eq!(outer_request_cost(paid - 1, connect_ip), (bare, 0));
    }
}

#[test]
fn a_refused_outer_request_pays_nothing() {
    let mut pair = FecPair::new(StealthConfig::stealth());
    pair.client.ensure_http3_initialized().expect("HTTP/3");
    pair.server.ensure_http3_initialized().expect("HTTP/3");
    // GOAWAY with identifier 0 on the control stream of the server.
    pair.server.conn.stream_send(3, &[0x07, 0x01, 0x00], false).expect("GOAWAY");
    pair.settle();
    pair.client.poll_http3().expect("poll");
    let now = pair.client.clock.now();
    let ledger = pair.client.stealth_manager.build_wire_ledger(now);
    pair.client.conn.set_wire_ledger(ledger);
    let remaining = |pair: &mut FecPair| pair.client.conn.wire_ledger_mut().unwrap().remaining(now);
    let before = remaining(&mut pair);
    assert!(pair.client.send_http3_request("/").is_err());
    assert_eq!(remaining(&mut pair), before);
}

#[test]
fn circuit_headers_roundtrip_a_bounded_identity_without_path_disclosure() {
    let mut connection = test_connection();
    let circuit_id = [0xab; 16];
    connection.set_circuit_context(circuit_id, 3);

    let headers = connection.build_masque_request_headers();

    assert_eq!(QuicFuscateConnection::peer_circuit(&headers), Ok(Some((circuit_id, 3))));
    assert_eq!(
        headers
            .iter()
            .filter(|header| header.name().eq_ignore_ascii_case(b"x-qf-circuit-id"))
            .count(),
        1
    );
    assert!(!headers.iter().any(|header| {
        header.name().eq_ignore_ascii_case(b"x-qf-circuit-path")
            || header.name().eq_ignore_ascii_case(b"x-qf-circuit-depth")
    }));
}

#[test]
fn circuit_headers_reject_missing_duplicate_and_out_of_range_budgets() {
    let id =
        crate::transport::h3::Header::new(b"x-qf-circuit-id", b"abababababababababababababababab");
    assert!(QuicFuscateConnection::peer_circuit(std::slice::from_ref(&id)).is_err());
    let invalid_budget = crate::transport::h3::Header::new(b"x-qf-hop-budget", b"9");
    assert!(QuicFuscateConnection::peer_circuit(&[id.clone(), invalid_budget]).is_err());
    let valid_budget = crate::transport::h3::Header::new(b"x-qf-hop-budget", b"1");
    assert!(QuicFuscateConnection::peer_circuit(&[id.clone(), id, valid_budget]).is_err());
}

#[test]
fn send_only_feedback_does_not_replay_stale_loss_into_auto_fec() {
    let mut fec = AdaptiveFec::new(FecConfig::product_default());
    let send_only = crate::transport::connection::FecCallbackFeedback {
        sent_packets: 1,
        acked_packets: 0,
        lost_packets: 0,
    };

    for _ in 0..64 {
        QuicFuscateConnection::apply_fec_transport_feedback(&mut fec, send_only, 1.0);
    }

    assert_eq!(
        fec.current_mode(),
        crate::fec::FecMode::Zero,
        "send callbacks alone must not turn a stale CC loss rate into FEC repair pressure"
    );
}

#[test]
fn h3_tunnel_decoder_reassembles_segmented_packet() {
    let packet = [0x45, 0, 0, 20, 1, 2, 3, 4];
    let frame = framed_tunnel_packet(&packet);
    let mut decoder = H3TunnelFrameDecoder::default();
    let mut decoded = Vec::new();

    decoder.push(&frame[..3], |value| decoded.push(value.to_vec())).unwrap();
    decoder.push(&frame[3..7], |value| decoded.push(value.to_vec())).unwrap();
    decoder.push(&frame[7..], |value| decoded.push(value.to_vec())).unwrap();

    assert_eq!(decoded, vec![packet.to_vec()]);
    assert!(decoder.pending.is_empty());
}

#[test]
fn h3_tunnel_decoder_splits_coalesced_packets() {
    let ipv4 = [0x45, 0, 0, 20];
    let ipv6 = [0x60, 0, 0, 0, 0, 0, 59, 64];
    let mut data = framed_tunnel_packet(&ipv4);
    data.extend_from_slice(&framed_tunnel_packet(&ipv6));
    let mut decoder = H3TunnelFrameDecoder::default();
    let mut decoded = Vec::new();

    decoder.push(&data, |value| decoded.push(value.to_vec())).unwrap();

    assert_eq!(decoded, vec![ipv4.to_vec(), ipv6.to_vec()]);
    assert!(decoder.pending.is_empty());
}

#[test]
fn h3_tunnel_decoder_rejects_unframed_body() {
    let mut decoder = H3TunnelFrameDecoder::default();
    let error = decoder.push(&[0x45, 0, 0, 20, 1, 2], |_| {}).unwrap_err();

    assert_eq!(error, "invalid H3 tunnel frame magic");
    assert!(decoder.pending.is_empty());
}

#[test]
fn h3_tunnel_decoder_rejects_empty_non_ip_and_oversized_input() {
    let mut decoder = H3TunnelFrameDecoder::default();
    let empty = framed_tunnel_packet(&[]);
    assert_eq!(decoder.push(&empty, |_| {}).unwrap_err(), "empty H3 tunnel packet");

    let non_ip = framed_tunnel_packet(&[0x30, 1, 2]);
    assert_eq!(
        decoder.push(&non_ip, |_| {}).unwrap_err(),
        "H3 tunnel frame does not contain an IP packet"
    );

    let oversized = vec![0u8; MAX_H3_TUNNEL_PENDING_LEN + 1];
    assert_eq!(
        decoder.push(&oversized, |_| {}).unwrap_err(),
        "H3 tunnel frame buffer exceeded its bounded capacity"
    );
}

#[test]
fn masque_downlink_queue_bounds_bytes_and_preserves_fifo() {
    let mut queue = MasqueDownlinkQueue::new(2, 4);
    queue.enqueue(vec![1, 2]).unwrap();
    queue.enqueue(vec![3]).unwrap();
    assert_eq!(queue.enqueue(vec![4]), Err(MasqueDownlinkQueueReject::PacketCapacity));

    assert_eq!(queue.pop_front(), Some(vec![1, 2]));
    assert_eq!(queue.enqueue(vec![4, 5, 6, 7]), Err(MasqueDownlinkQueueReject::ByteCapacity));
    assert_eq!(queue.pop_front(), Some(vec![3]));
    assert_eq!(queue.len(), 0);
    assert_eq!(queue.bytes(), 0);

    queue.enqueue(vec![6, 7]).unwrap();
    assert_eq!(queue.discard_all(), (1, 2));
    assert_eq!(queue.bytes(), 0);
}

#[test]
fn masque_downlink_retry_precedes_later_responses_and_shutdown_discards_all_ownership() {
    let mut connection = test_connection();
    let queue = Arc::new(std::sync::Mutex::new(MasqueDownlinkQueue::new(4, 64)));
    {
        let mut pending = queue.lock().unwrap();
        pending.enqueue(vec![1]).unwrap();
        pending.enqueue(vec![2]).unwrap();
    }
    connection.set_masque_downlink_queue(Arc::clone(&queue));

    let first = connection.pop_masque_downlink_packet().unwrap();
    connection.retry_masque_downlink_packet(first);
    assert_eq!(connection.pop_masque_downlink_packet(), Some(vec![1]));
    assert_eq!(connection.pop_masque_downlink_packet(), Some(vec![2]));

    queue.lock().unwrap().enqueue(vec![3, 4]).unwrap();
    connection.retry_masque_downlink_packet(vec![5, 6, 7]);
    assert_eq!(connection.discard_masque_downlink_packets(), (2, 5));
    assert!(connection.pop_masque_downlink_packet().is_none());
}

#[test]
fn next_hop_masque_payload_bypasses_ip_normalization_byte_exactly() {
    let target = MasqueUdpTarget::parse_authority("relay.example:443").expect("valid relay target");
    let binding = MasqueFlowBinding {
        stream_id: 4,
        target: Some(target.clone()),
        purpose: MasqueFlowPurpose::NextHopUdp,
        generation: Some(7),
        circuit_id: Some([1; 16]),
        hop_budget: Some(1),
        accepted: true,
        control_sent: false,
    };
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed);
    let relay: MasqueRelayHandler =
        Arc::new(std::sync::Mutex::new(Box::new(move |flow_id, received_target, payload| {
            observed_clone.lock().unwrap().push((
                flow_id,
                received_target.clone(),
                payload.to_vec(),
            ));
        })));
    let mut opaque_inner_quic = vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
    let payload_len = opaque_inner_quic.len();

    QuicFuscateConnection::dispatch_bound_masque_payload(
        9,
        Some(&binding),
        &mut opaque_inner_quic,
        payload_len,
        &None,
        &None,
        &None,
        &Some(relay),
        &PacketNormalizer::new(OsFingerprintProfile::Disabled),
    );

    assert_eq!(
        observed.lock().unwrap().as_slice(),
        &[(9, target, vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x01])]
    );
}

#[test]
fn tun_ip_masque_payload_rejects_the_same_non_ip_bytes() {
    let binding = MasqueFlowBinding {
        stream_id: 4,
        target: None,
        purpose: MasqueFlowPurpose::TunIp,
        generation: Some(7),
        circuit_id: None,
        hop_budget: None,
        accepted: true,
        control_sent: false,
    };
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed);
    let datagram: DatagramHandler = Arc::new(std::sync::Mutex::new(Box::new(move |payload| {
        observed_clone.lock().unwrap().push(payload.to_vec());
    })));
    let mut non_ip = vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
    let payload_len = non_ip.len();

    QuicFuscateConnection::dispatch_bound_masque_payload(
        9,
        Some(&binding),
        &mut non_ip,
        payload_len,
        &Some(datagram),
        &None,
        &None,
        &None,
        &PacketNormalizer::new(OsFingerprintProfile::Disabled),
    );

    assert!(observed.lock().unwrap().is_empty());
}

#[test]
fn peer_connect_ip_flow_active_ignores_relay_flows() {
    let mut connection = test_connection();
    connection.masque_peer_flows.insert(
        1,
        MasqueFlowBinding {
            stream_id: 4,
            target: Some(MasqueUdpTarget::parse_authority("relay.example:443").unwrap()),
            purpose: MasqueFlowPurpose::NextHopUdp,
            generation: Some(7),
            circuit_id: Some([1; 16]),
            hop_budget: Some(1),
            accepted: true,
            control_sent: false,
        },
    );
    assert!(!connection.peer_connect_ip_flow_active());

    connection.masque_peer_flows.insert(
        2,
        MasqueFlowBinding {
            stream_id: 8,
            target: None,
            purpose: MasqueFlowPurpose::TunIp,
            generation: Some(7),
            circuit_id: None,
            hop_budget: None,
            accepted: true,
            control_sent: false,
        },
    );
    assert!(connection.peer_connect_ip_flow_active());
}

/// A connection that relays to a next hop on flow 1, with these answers waiting.
fn relay_with_responses(responses: Vec<Vec<u8>>) -> QuicFuscateConnection {
    let mut connection = test_connection();
    *connection.conn = crate::transport::connection::bench_paired_1rtt_connections().client;
    connection.h3_conn = Some(
        crate::transport::h3::Connection::with_transport(
            &mut connection.conn,
            &crate::transport::h3::Config::new().unwrap(),
        )
        .unwrap(),
    );
    connection.masque_peer_flows.insert(
        1,
        MasqueFlowBinding {
            stream_id: 4,
            target: Some(MasqueUdpTarget::parse_authority("relay.example:443").unwrap()),
            purpose: MasqueFlowPurpose::NextHopUdp,
            generation: Some(7),
            circuit_id: Some([1; 16]),
            hop_budget: Some(1),
            accepted: true,
            control_sent: false,
        },
    );
    let mut queue = MasqueRelayResponseQueue::new(8, 200_000);
    for response in responses {
        queue.enqueue(1, response).unwrap();
    }
    connection.set_masque_relay_response_queue(Arc::new(std::sync::Mutex::new(queue)));
    connection
}

/// The next hop looks for its path MTU with datagrams that are too large for this one.
#[test]
fn an_oversized_relay_response_does_not_hold_back_the_others() {
    let lengths = [100, 60_000, 200, 60_000, 300];
    let mut connection = relay_with_responses(lengths.map(|length| vec![7; length]).to_vec());
    let before = connection.conn.dgram_send_queue_len();

    assert_eq!(connection.flush_masque_relay_responses().unwrap(), 3);
    assert_eq!(connection.conn.dgram_send_queue_len() - before, 3);
    assert!(connection.masque_relay_response_queue().unwrap().lock().unwrap().is_empty());
}

/// An encrypted packet for the next hop can start like an IP packet with bulk data.
#[test]
fn a_relayed_packet_is_protected_whatever_its_bytes_look_like() {
    let mut lookalike = vec![0u8; 600];
    lookalike[0] = 0x45;
    lookalike[9] = 17;
    lookalike[24..26].copy_from_slice(&580u16.to_be_bytes());
    let mut connection = relay_with_responses(vec![lookalike.clone()]);
    connection.flush_masque_relay_responses().unwrap();
    // As an IP packet of a tunnel the same bytes are bulk data.
    let h3 = connection.h3_conn.as_mut().unwrap();
    h3.send_masque_datagram(&mut connection.conn, 4, &lookalike).unwrap();

    let mut wire = [0u8; 1500];
    let mut bulk = Vec::new();
    while let Ok((length, info)) = connection.conn.send(&mut wire) {
        if length > 600 {
            bulk.push(info.bulk_only);
        }
    }
    assert_eq!(bulk, [false, true]);
}

/// A queued FEC packet must survive a failed write instead of being silently discarded.
///
/// The send path previously popped the packet before `write_to()` could fail, so an
/// output-capacity failure lost application data while backpressure counters stayed at zero.
#[test]
fn buffered_fec_packet_survives_an_output_capacity_failure() {
    let mut connection = test_connection();
    *connection.conn = crate::transport::connection::bench_paired_1rtt_connections().client;

    let payload = [0x40, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(7, &payload, None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(8, &payload, None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });

    // A buffer far too small for the packet forces the write to fail.
    let mut tiny = [0u8; 2];
    assert!(
        connection.send_with_info(&mut tiny).is_err(),
        "an undersized output buffer must fail rather than truncate"
    );
    assert_eq!(
        connection.outgoing_fec_packets.len(),
        2,
        "a failed write must leave both packets queued"
    );

    // The retry with adequate capacity emits the same first packet, preserving FIFO order.
    let mut wire = [0u8; 2048];
    let (written, _) = connection.send_with_info(&mut wire).expect("retry must succeed");
    assert!(written > 0);
    assert_eq!(
        connection.outgoing_fec_packets.len(),
        1,
        "exactly one packet is committed per successful send"
    );

    let (second, _) = connection.send_with_info(&mut wire).expect("second retry");
    assert!(second > 0);
    assert!(
        connection.outgoing_fec_packets.is_empty(),
        "the queue drains in order once capacity allows"
    );
}

#[test]
fn pending_path_control_preempts_buffered_fec_datagram() {
    let mut connection = test_connection();
    *connection.conn = crate::transport::connection::bench_paired_1rtt_connections().client;
    let new_local: SocketAddr = "127.0.0.1:29103".parse().unwrap();
    let new_peer: SocketAddr = "127.0.0.1:29104".parse().unwrap();
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(99, &[0x40, 0x01, 0x02, 0x03], None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });
    connection.conn.migrate(new_local, new_peer).expect("migration candidate");
    assert_eq!(
        connection
            .conn
            .pending_path_validation_for_test()
            .map(|(_, local, peer, _)| { (local, peer) }),
        Some((new_local, new_peer))
    );
    assert!(connection.conn.has_sendable_path_control());
    let mut wire = [0u8; 2048];

    let (written, send_info) =
        connection.send_with_info(&mut wire).expect("path control must serialize");

    assert!(written > 0);
    assert_eq!(
        (
            send_info.from,
            send_info.to,
            send_info.path_control,
            connection.conn.has_sendable_path_control(),
            connection.outgoing_fec_packets.len(),
        ),
        (new_local, new_peer, true, false, 1)
    );
}

/// A report counts as loss only while its sequence numbers are the current ones.
#[test]
fn only_a_report_of_the_current_epoch_counts_as_loss() {
    let mut sender = test_connection_with(StealthConfig::performance());
    sender.fec_tx_profile = Some(WireProfile { epoch: 12, source_count: 4, total_count: 6 });
    let entries = [1, 2, 3].map(|sequence| wire::RecoveredSource { sequence, packet_len: 1200 });
    let mut frame = [0u8; wire::MAX_REPORT_LEN];
    sender.conn.take_fec_callback_feedback();
    for (epoch, lost) in [(11, 0), (12, 3), (13, 0)] {
        let len = wire::write_report(epoch, &entries, &mut frame).expect("report");
        sender.receive_fec_frame(&frame[..len], &mut Vec::new());
        assert_eq!(sender.conn.take_fec_callback_feedback().lost_packets, lost, "epoch {epoch}");
    }
}

#[test]
fn turning_fec_off_keeps_queued_packets_and_resets_the_send_state() {
    let mut connection = test_connection();
    for id in [10, 11, 12] {
        connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
            packet: fec_packet(id, &[id as u8; 8], None),
            send_info: test_send_info(),
            congestion_controlled: true,
            paired: false,
        });
    }
    connection.fec_tx_profile = Some(WireProfile { epoch: 9, source_count: 4, total_count: 7 });
    connection.fec_tx_sequence = 13;
    connection.fec_tx_active = true;

    let change = connection.set_fec_control_policy(crate::fec::FecControlPolicy::Off);

    assert_eq!((change.queued_sources_preserved, change.queued_repairs_discarded), (3, 0));
    let queued: Vec<_> = connection.outgoing_fec_packets.iter().map(|p| p.packet.id).collect();
    assert_eq!(queued, [10, 11, 12]);
    assert_eq!(connection.fec.current_mode(), crate::fec::FecMode::Zero);
    assert!(connection.fec_tx_profile.is_none() && !connection.fec_tx_active);
    assert_eq!(connection.fec_tx_sequence, 0);
}

#[test]
fn active_fec_policy_commands_are_last_wins_and_idempotent() {
    let mut connection = test_connection();

    let off = connection.set_fec_control_policy(crate::fec::FecControlPolicy::Off);
    let repeated_off = connection.set_fec_control_policy(crate::fec::FecControlPolicy::Off);
    let auto = connection.set_fec_control_policy(crate::fec::FecControlPolicy::Auto);

    assert_eq!(off.controller.effective_policy, crate::fec::FecControlPolicy::Off);
    assert_eq!(repeated_off.controller.previous_policy, crate::fec::FecControlPolicy::Off);
    assert_eq!(repeated_off.queued_repairs_discarded, 0);
    assert_eq!(auto.controller.effective_policy, crate::fec::FecControlPolicy::Auto);
    assert_eq!(auto.controller.effective_mode, crate::fec::FecMode::Zero);
    assert_eq!(connection.fec.control_policy(), crate::fec::FecControlPolicy::Auto);
}

#[test]
fn connection_mutex_serializes_concurrent_fec_commands_with_last_accepted_winning() {
    let connection = Arc::new(parking_lot::Mutex::new(test_connection()));
    let (off_done_tx, off_done_rx) = std::sync::mpsc::channel();
    let off_connection = Arc::clone(&connection);
    let off_thread = std::thread::spawn(move || {
        let change =
            off_connection.lock().set_fec_control_policy(crate::fec::FecControlPolicy::Off);
        off_done_tx.send(change).expect("publish Off acknowledgement");
    });
    let auto_connection = Arc::clone(&connection);
    let auto_thread = std::thread::spawn(move || {
        let off = off_done_rx.recv().expect("wait for accepted Off command");
        assert_eq!(off.controller.effective_policy, crate::fec::FecControlPolicy::Off);
        auto_connection.lock().set_fec_control_policy(crate::fec::FecControlPolicy::Auto)
    });

    off_thread.join().expect("Off command thread");
    let auto = auto_thread.join().expect("Auto command thread");
    let snapshot = connection.lock().fec_telemetry_snapshot();

    assert_eq!(auto.controller.previous_policy, crate::fec::FecControlPolicy::Off);
    assert_eq!(auto.controller.effective_policy, crate::fec::FecControlPolicy::Auto);
    assert_eq!(snapshot.control_policy, crate::fec::FecControlPolicy::Auto);
    assert_eq!(snapshot.active_mode, crate::fec::FecMode::Zero);
    assert_eq!(snapshot.policy_transitions, 2);
}

#[test]
fn connection_stats_congestion_update_window_rotation() {
    let mut stats = ConnectionStats::default();
    let cap = transport_accel::CONGESTION_WINDOW_SIZE;
    for i in 0..(cap + 5) {
        let sample = CongestionSample {
            cwnd: (i as u32) * 1000,
            bytes_in_flight: (i as u32) * 500,
            delivery_rate: (i as u32) * 100,
            lost_packets: i as u32,
        };
        stats.record_congestion_sample(sample);
    }
    assert_eq!(stats.congestion_sample_count(), cap);
}

#[test]
fn env_optional_trimmed_returns_none_for_missing() {
    let result =
        QuicFuscateConnection::env_optional_trimmed("QUICFUSCATE_TEST_NONEXISTENT_VAR_XYZ");
    assert!(result.is_none());
}

#[test]
fn env_optional_trimmed_trims_whitespace() {
    let _env_lock = crate::env_utils::test_support::acquire_env_lock();
    let key = "QUICFUSCATE_TEST_TRIM_WS";
    std::env::set_var(key, "  hello  ");
    let result = QuicFuscateConnection::env_optional_trimmed(key);
    assert_eq!(result, Some("hello".to_string()));
    std::env::remove_var(key);
}

#[test]
fn env_optional_trimmed_returns_none_for_empty() {
    let _env_lock = crate::env_utils::test_support::acquire_env_lock();
    let key = "QUICFUSCATE_TEST_TRIM_EMPTY";
    std::env::set_var(key, "   ");
    let result = QuicFuscateConnection::env_optional_trimmed(key);
    assert!(result.is_none());
    std::env::remove_var(key);
}

#[test]
fn inject_qkey_auth_header_adds_header() {
    let mut headers = vec![];
    QuicFuscateConnection::inject_qkey_auth_header(Some("abc123"), &mut headers);
    assert_eq!(headers.len(), 1);
    assert_eq!(headers[0].name(), b"x-qf-auth");
    assert_eq!(headers[0].value(), b"abc123");
}

#[test]
fn inject_qkey_auth_header_skips_empty_token() {
    let mut headers = vec![];
    QuicFuscateConnection::inject_qkey_auth_header(Some("  "), &mut headers);
    assert!(headers.is_empty());
}

#[test]
fn inject_qkey_auth_header_replaces_existing() {
    let mut headers = vec![
        crate::transport::h3::Header::new(b"x-qf-auth", b"old"),
        crate::transport::h3::Header::new(b"content-type", b"text"),
    ];
    QuicFuscateConnection::inject_qkey_auth_header(Some("new_token"), &mut headers);
    assert_eq!(headers.len(), 2);
    let auth = headers.iter().find(|h| h.name() == b"x-qf-auth").unwrap();
    assert_eq!(auth.value(), b"new_token");
}

#[test]
fn inject_qkey_auth_header_noop_without_token() {
    let mut headers = vec![crate::transport::h3::Header::new(b"host", b"example.com")];
    QuicFuscateConnection::inject_qkey_auth_header(None, &mut headers);
    assert_eq!(headers.len(), 1);
}

#[test]
fn outbound_stealth_release_merges_to_single_latest_deadline() {
    let now = Instant::now();
    let manager_delay = Duration::from_millis(8);
    let transport_jitter = Duration::from_millis(3);
    let release = QuicFuscateConnection::compute_outbound_stealth_release(
        now,
        Some(manager_delay),
        Some(transport_jitter),
    )
    .expect("both delays should produce a release");
    assert_eq!(release, now + manager_delay);

    let jitter_only =
        QuicFuscateConnection::compute_outbound_stealth_release(now, None, Some(transport_jitter))
            .expect("transport jitter alone should schedule release");
    assert_eq!(jitter_only, now + transport_jitter);
}

#[test]
fn shaping_delay_clamps_to_one_quarter_of_pto() {
    let requested = Duration::from_millis(50);
    let pto = Duration::from_millis(20);
    assert_eq!(
        QuicFuscateConnection::clamp_shaping_delay(requested, pto),
        Duration::from_millis(5)
    );
    assert_eq!(
        QuicFuscateConnection::clamp_shaping_delay(Duration::from_millis(2), pto),
        Duration::from_millis(2)
    );
    assert!(QuicFuscateConnection::clamp_shaping_delay(requested, Duration::ZERO).is_zero());
}

#[test]
fn outbound_stealth_release_none_when_no_delays() {
    let now = Instant::now();
    assert!(QuicFuscateConnection::compute_outbound_stealth_release(now, None, None).is_none());
}

#[test]
fn outbound_pacer_releases_one_quantum_at_estimated_rate() {
    let now = Instant::now();
    let mut pacer = OutboundPacer::default();

    pacer.record_send(now, 1500, 4500, 3_000_000);
    pacer.record_send(now, 1500, 4500, 3_000_000);
    assert!(!pacer.is_blocked(now, false));

    pacer.record_send(now, 1500, 4500, 3_000_000);
    assert!(pacer.is_blocked(now + Duration::from_micros(1499), false));
    assert!(!pacer.is_blocked(now + Duration::from_micros(1500), false));
}

#[test]
fn outbound_pacer_keeps_its_rate_although_timers_are_late() {
    const RATE: u64 = 12_500_000;
    const BURST: usize = 12_500;
    let start = Instant::now();
    let mut pacer = OutboundPacer::default();
    // The timer of the event loop only knows whole milliseconds and is 0.4 ms late.
    let mut sent = 0usize;
    for tick in 0..1_000u32 {
        let now = start + Duration::from_micros(u64::from(tick) * 1_000 + 400);
        while !pacer.is_blocked(now, true) {
            pacer.record_send(now, 1_250, BURST, RATE);
            sent += 1_250;
        }
    }
    let share = sent as f64 / RATE as f64;
    assert!((0.98..=1.02).contains(&share), "sent {share:.2} of the rate");

    // A second without data allows one burst more, not a second's worth.
    let later = start + Duration::from_secs(2);
    let mut burst = 0usize;
    while !pacer.is_blocked(later, false) {
        pacer.record_send(later, 1_250, BURST, RATE);
        burst += 1_250;
    }
    assert!((BURST..=2 * BURST).contains(&burst), "{burst} bytes at once");
}

/// The loop of a server looks after waiting data every 5 ms. With bursts of three packets two of
/// them per visit were all that got out, and the model took that for the bandwidth of the path.
#[test]
fn waiting_data_keeps_its_rate_although_the_loop_comes_rarely() {
    const RATE: u64 = 20_000_000;
    const PACKET: usize = 1_472;
    let start = Instant::now();
    let mut pacer = OutboundPacer::default();
    let mut sent = 0usize;
    let mut most = 0usize;
    for visit in 0..200u32 {
        let now = start + Duration::from_millis(5) * visit;
        let before = sent;
        while !pacer.is_blocked(now, true) {
            pacer.record_send(now, PACKET, 3 * PACKET, RATE);
            sent += PACKET;
        }
        most = most.max(sent - before);
    }
    let share = sent as f64 / RATE as f64;
    assert!((0.98..=1.02).contains(&share), "sent {share:.2} of the rate");
    assert!(most <= RATE as usize / 190, "{most} bytes at once");

    // The data ran out and a second passes: one burst more, as if nothing had waited before.
    let later = start + Duration::from_secs(2);
    assert!(!pacer.is_blocked(later, false));
    let mut burst = 0usize;
    loop {
        pacer.record_send(later, PACKET, 3 * PACKET, RATE);
        burst += PACKET;
        if pacer.is_blocked(later, true) {
            break;
        }
    }
    assert!(burst <= 6 * PACKET, "{burst} bytes at once");
}

#[test]
fn next_send_deadline_includes_outer_pacer_release() {
    let mut connection = test_connection();
    let now = Instant::now();
    connection.outbound_pacer.next_release = Some(now);
    let recovery_deadline = connection.conn.recovery_deadline();

    assert_eq!(connection.next_outbound_release_deadline(), Some(now));
    assert_eq!(
        connection.next_send_deadline(),
        Some(recovery_deadline.map_or(now, |d| now.min(d)))
    );
}

#[test]
fn next_send_deadline_includes_full_padding_cadence() {
    let mut connection = test_connection();
    *connection.conn = crate::transport::connection::bench_paired_1rtt_connections().client;
    connection
        .conn
        .apply_traffic_analysis_policy(crate::transport::config::TrafficAnalysisPolicy {
            defense: crate::transport::config::TrafficAnalysisDefense::FullPadding,
            chaff_rate_pps: 10,
            chaff_size_bytes: 1500,
            constant_rate_pps: 0,
            idle_timeout_ms: 60_000,
            ramp_down_ms: 5_000,
        })
        .expect("valid full-padding policy");
    let traffic_deadline =
        connection.conn.traffic_analysis_deadline().expect("traffic-analysis deadline");
    let recovery_deadline = connection.conn.recovery_deadline();

    assert!(recovery_deadline.is_none_or(|deadline| traffic_deadline < deadline));
    assert_eq!(connection.next_send_deadline(), Some(traffic_deadline));
}

/// The peer builds on an ACK within the promised delay. Without this deadline the event loops slept
/// on, and a sender with a small window stood still until something else woke them.
#[test]
fn a_lone_packet_wakes_the_sender_for_its_ack() {
    let mut pair = crate::transport::connection::bench_paired_1rtt_connections();
    let ping = crate::transport::Frame::Ping { mtu_probe: None };
    let mut packet = [0u8; 2048];
    let mut arrive = |connection: &mut QuicFuscateConnection| {
        let length = pair.server.send_test_short_frame(&mut packet, &ping).expect("ping");
        let info = crate::transport::RecvInfo {
            from: pair.recv_info.to,
            to: pair.recv_info.from,
            ecn: None,
        };
        connection.conn.recv(&mut packet[..length], &info).expect("arrival");
    };
    let mut connection = test_connection();
    *connection.conn = pair.client;
    let mut out = [0u8; 2048];
    arrive(&mut connection);
    connection.conn.send(&mut out).expect("the first ACK goes out at once");
    assert_eq!(connection.conn.ack_deadline(), None);

    let arrived = Instant::now();
    arrive(&mut connection);
    assert!(!connection.conn.has_pending_application_ack(), "one packet is no reason to hurry");
    let deadline = connection.next_send_deadline().expect("a deadline");
    assert!(deadline >= arrived + Duration::from_millis(25));
    assert!(deadline <= Instant::now() + Duration::from_millis(25));
}

#[test]
fn next_send_deadline_includes_tls_handshake_readiness() {
    let mut connection = test_connection();
    connection.conn.enable_tls("unified").expect("unified TLS provider");
    let mut profile = qf_stealth::TlsProfile::chrome_130();
    // Wide margin: the provider clock is the real system clock, and a stalled
    // CI scheduler slice could otherwise eat a sub-second window between
    // configure_tls and the readiness read (observed as a CI flake).
    profile.timing_jitter = Some(Duration::from_secs(30));
    connection.conn.configure_tls(&profile, "example.com").expect("TLS profile");

    let ready_at = connection
        .conn
        .handshake_send_ready_at()
        .expect("profile jitter must arm a handshake readiness deadline");

    assert!(ready_at > Instant::now());
    assert_eq!(connection.next_send_deadline(), Some(ready_at));
}

#[test]
fn outbound_pacer_reset_removes_release_and_partial_burst() {
    let now = Instant::now();
    let mut pacer = OutboundPacer::default();
    pacer.record_send(now, 4500, 4500, 1_000_000);

    pacer.reset();

    assert!(!pacer.is_blocked(now, false));
    assert_eq!(pacer.burst_bytes, 0);
    assert!(pacer.burst_last_at.is_none());
    assert!(pacer.next_release.is_none());
}

#[test]
fn outbound_pacer_decays_partial_burst_after_elapsed_time() {
    let now = Instant::now();
    let mut pacer = OutboundPacer::default();

    pacer.record_send(now, 4_000, 4_500, 1_000_000);
    pacer.record_send(now + Duration::from_millis(2), 1_000, 4_500, 1_000_000);

    assert!(pacer.next_release.is_none());
    assert_eq!(pacer.burst_bytes, 3_000);
}

// ---------------------------------------------------------------------------
// TODO-1015: ChameleonFlow bounded reorder window on bulk datagrams
// ---------------------------------------------------------------------------

fn bulk_send_info() -> crate::transport::SendInfo {
    let mut info = test_send_info();
    info.bulk_only = true;
    info
}

#[test]
fn reorder_window_permutates_ripe_bulk_run() {
    let mut connection = test_connection();
    // Join-time swaps permute the bulk run while every displacement
    // stays bounded to <= 1 position: each packet's join index vs its
    // final queue position must never differ by more than one slot -
    // the invariant that keeps reorder below QUIC's packet-threshold
    // loss detection (k = 3, TODO-1017). Over 64 trains the fair coin
    // must fire at least once and the order must actually change.
    let mut saw_permutation = false;
    for _ in 0..64 {
        connection.outgoing_fec_packets.clear();
        for id in 0..6u64 {
            connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
                packet: fec_packet(id, &[id as u8; 8], None),
                send_info: bulk_send_info(),
                congestion_controlled: true,
                paired: false,
            });
            connection.pair_swap_on_join();
        }
        for (position, entry) in connection.outgoing_fec_packets.iter().enumerate() {
            let join_index = entry.packet.id as usize;
            assert!(
                position.abs_diff(join_index) <= 1,
                "reorder displacement must stay below the loss threshold"
            );
            if position != join_index {
                saw_permutation = true;
            }
        }
    }
    assert!(saw_permutation, "the fair coin must swap at least once over 64 trains");
}

#[test]
fn reorder_paired_member_never_swaps_twice() {
    let mut connection = test_connection();
    // A `paired` entry already spent its one allowed swap: a fresh bulk
    // datagram joining behind it must not swap with it, so a displaced
    // packet can never slip a second position (TODO-1017).
    for (id, paired) in [(0u64, true), (1, true)] {
        connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
            packet: fec_packet(id, &[id as u8; 8], None),
            send_info: bulk_send_info(),
            congestion_controlled: true,
            paired,
        });
    }
    for _ in 0..64 {
        connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
            packet: fec_packet(99, &[0x99; 8], None),
            send_info: bulk_send_info(),
            congestion_controlled: true,
            paired: false,
        });
        connection.pair_swap_on_join();
        assert_eq!(
            connection.outgoing_fec_packets.back().map(|entry| entry.packet.id),
            Some(99),
            "a paired predecessor must not swap - the displaced member stays put"
        );
        connection.outgoing_fec_packets.pop_back();
    }
}

#[test]
fn reorder_window_control_head_keeps_fifo_priority() {
    let mut connection = test_connection();
    // A control/ACK queue head keeps strict FIFO priority even when a
    // bulk train joins behind it - swaps only ever touch bulk pairs, so
    // the non-bulk entry never leaves its absolute position.
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(1, &[0xAA; 8], None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });
    for id in 2..6u64 {
        connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
            packet: fec_packet(id, &[id as u8; 8], None),
            send_info: bulk_send_info(),
            congestion_controlled: true,
            paired: false,
        });
        connection.pair_swap_on_join();
    }
    assert_eq!(
        connection.outgoing_fec_packets.front().map(|entry| entry.packet.id),
        Some(1),
        "a non-bulk head emits first no matter how the bulk train permutes"
    );
    // The bulk train behind it may permute but must keep every member
    // within one slot of its join index.
    for (position, entry) in connection.outgoing_fec_packets.iter().enumerate().skip(1) {
        assert!(position.abs_diff(entry.packet.id as usize - 1) <= 1);
    }
}

#[test]
fn deferral_window_opens_as_timer_and_surfaces_deadline() {
    let connection = test_connection();
    let now = Instant::now();
    let edge = now + Duration::from_millis(2);

    assert!(!connection.deferral_window_open(now), "no window armed yet");
    connection.bulk_window_release.set(Some(edge));

    assert!(
        connection.deferral_window_open(now),
        "an armed bulk window must stall production until its edge"
    );
    assert_eq!(
        connection.next_outbound_release_deadline(),
        Some(edge),
        "the runtime must wake at the window edge, not a fixed tick"
    );
    assert!(
        !connection.deferral_window_open(edge),
        "the window is consumed at its edge, never held past it"
    );

    // The stealth window participates in the same stall + deadline merge.
    connection.bulk_window_release.set(None);
    connection.stealth_window_release.set(Some(edge));
    assert!(connection.deferral_window_open(now));
    assert_eq!(connection.next_outbound_release_deadline(), Some(edge));
}

#[test]
fn reorder_window_tick_arms_gather_timer_not_packet_hold() {
    let mut connection = test_connection();
    let now = Instant::now();
    let bulk = bulk_send_info();

    // Disabled stealth timing never arms a window, even inside a burst.
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(9, &[0xCC; 8], None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });
    connection.reorder_window_tick(&bulk, now);
    assert!(connection.bulk_window_release.get().is_none());

    // Enabled stealth timing still skips a lone bulk packet. The bench pair
    // runs with external pacing on, which gates the jitter path off.
    connection.conn.set_external_pacing_for_test(false);
    connection.conn.set_stealth_timing_for_test(true, 5_000);
    connection.outgoing_fec_packets.clear();
    connection.reorder_window_tick(&bulk, now);
    assert!(
        connection.bulk_window_release.get().is_none(),
        "a lone bulk packet pays latency with zero redistribution gain"
    );

    // With a queued burst the window arms, bounded by the ceiling. A zero
    // draw legitimately arms nothing (~1/3001 chance), so retry ticks.
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(10, &[0xDD; 8], None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });
    let mut armed_at = None;
    for _ in 0..64 {
        if connection.bulk_window_release.get().is_none() {
            connection.reorder_window_tick(&bulk, now);
        }
        if let Some(edge) = connection.bulk_window_release.get() {
            armed_at = Some(edge);
            break;
        }
    }
    let edge = armed_at.expect("burst-context bulk must arm the gather window");
    assert!(edge > now);
    assert!(edge - now <= Duration::from_micros(QuicFuscateConnection::REORDER_HOLD_MAX_US));

    // A mid-window tick keeps the timer without re-arming or clearing.
    connection.reorder_window_tick(&bulk, now + (edge - now) / 2);
    assert_eq!(connection.bulk_window_release.get(), Some(edge));
    assert!(!connection.burst_draining.get());

    // The first tick past the edge consumes the window and arms the drain
    // instead of opening a new window for that packet.
    connection.reorder_window_tick(&bulk, edge + Duration::from_micros(1));
    assert!(connection.bulk_window_release.get().is_none());
    assert!(connection.burst_draining.get(), "the edge must arm the drain phase");

    // Non-bulk traffic never arms a window even mid-burst.
    connection.burst_draining.set(false);
    connection.reorder_window_tick(&test_send_info(), now);
    assert!(connection.bulk_window_release.get().is_none());
}

#[test]
fn reorder_quiet_phase_blocks_immediate_rearming() {
    let mut connection = test_connection();
    connection.conn.set_external_pacing_for_test(false);
    connection.conn.set_stealth_timing_for_test(true, 5_000);
    let bulk = bulk_send_info();
    let now = Instant::now();
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(10, &[0xDD; 8], None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });

    // Arm a window, then tick past its edge: the drain arms and the
    // quiet phase opens.
    let mut edge = None;
    for _ in 0..64 {
        if connection.bulk_window_release.get().is_none() {
            connection.reorder_window_tick(&bulk, now);
        }
        if let Some(e) = connection.bulk_window_release.get() {
            edge = Some(e);
            break;
        }
    }
    let edge = edge.expect("burst-context bulk must arm the gather window");
    connection.reorder_window_tick(&bulk, edge + Duration::from_micros(1));
    assert!(connection.burst_draining.get());
    let quiet_until =
        connection.reorder_quiet_until.get().expect("the window edge must open the quiet phase");
    assert!(quiet_until >= edge);

    // During the quiet phase no new window arms even with a live burst.
    connection.burst_draining.set(false);
    let mid_quiet = edge + Duration::from_nanos(500);
    assert!(mid_quiet < quiet_until);
    connection.reorder_window_tick(&bulk, mid_quiet);
    assert!(connection.bulk_window_release.get().is_none());
    assert!(!connection.burst_draining.get());

    // Once the quiet phase ends the train may gather again.
    let after_quiet = quiet_until + Duration::from_millis(1);
    connection.last_bulk_queued.set(Some(after_quiet));
    let mut rearmed = false;
    for _ in 0..64 {
        if connection.bulk_window_release.get().is_none() {
            connection.reorder_window_tick(&bulk, after_quiet);
        }
        if connection.bulk_window_release.get().is_some() {
            rearmed = true;
            break;
        }
    }
    assert!(rearmed, "a train after the quiet phase must be able to arm a window");
}

#[test]
fn reorder_window_marks_burst_trains_by_time() {
    let mut connection = test_connection();
    connection.conn.set_external_pacing_for_test(false);
    connection.conn.set_stealth_timing_for_test(true, 5_000);
    let bulk = bulk_send_info();
    let t0 = Instant::now();

    // Head of a train: nothing queued, no recent bulk -> no window.
    connection.reorder_window_tick(&bulk, t0);
    assert!(connection.bulk_window_release.get().is_none());

    // A follower inside REORDER_BURST_WINDOW joins the burst even with
    // empty queues - the timer gathers the train for the permuted drain.
    let t1 = t0 + Duration::from_millis(5);
    let mut armed = false;
    for _ in 0..64 {
        if connection.bulk_window_release.get().is_none() {
            connection.reorder_window_tick(&bulk, t1);
        }
        if connection.bulk_window_release.get().is_some() {
            armed = true;
            break;
        }
    }
    assert!(armed, "a train follower inside the window must arm the gather timer");

    // After a quiet gap beyond the window the next bulk is a new train
    // head and again passes without arming.
    connection.burst_draining.set(false);
    connection.bulk_window_release.set(None);
    let t2 = t1 + QuicFuscateConnection::REORDER_BURST_WINDOW + Duration::from_millis(5);
    connection.reorder_window_tick(&bulk, t2);
    assert!(connection.bulk_window_release.get().is_none());
}

#[test]
fn stealth_window_tick_arms_timer_and_edge_arms_drain() {
    let connection = test_connection();
    let now = Instant::now();
    let edge = now + Duration::from_millis(2);

    // No draw and a sub-granularity draw both arm nothing.
    connection.stealth_window_tick(None, now);
    connection.stealth_window_tick(Some(now + QuicFuscateConnection::STEALTH_MIN_WINDOW / 2), now);
    assert!(connection.stealth_window_release.get().is_none());

    // A real draw arms the gather timer; the packet itself rides out.
    connection.stealth_window_tick(Some(edge), now);
    assert_eq!(connection.stealth_window_release.get(), Some(edge));

    // Mid-window draws keep the shared edge instead of staggering per
    // packet deadlines.
    connection.stealth_window_tick(Some(now + Duration::from_millis(10)), now);
    assert_eq!(connection.stealth_window_release.get(), Some(edge));

    // The first tick past the edge consumes it and arms the drain.
    connection.stealth_window_tick(Some(edge + Duration::from_millis(5)), edge);
    assert!(connection.stealth_window_release.get().is_none());
    assert!(connection.burst_draining.get());

    // During the drain no new window arms - members ride the burst.
    connection.stealth_window_tick(Some(edge + Duration::from_millis(9)), edge);
    assert!(connection.stealth_window_release.get().is_none());
}

#[test]
fn empty_transport_backlog_ends_the_drain_epoch() {
    let mut connection = test_connection();
    connection.burst_draining.set(true);
    connection.drain_budget.set(4);
    let mut wire = [0u8; 2048];
    // The bench transport has nothing pending: send_with_info hits the
    // transport-Done path, which must release the drain flag once the
    // backlog is actually empty.
    let _ = connection.send_with_info(&mut wire);
    assert!(!connection.burst_draining.get(), "an emptied backlog ends the drain epoch");
}

#[test]
fn protected_packets_arm_the_reorder_window_but_repairs_never_do() {
    let mut connection = test_connection();
    connection.conn.set_external_pacing_for_test(false);
    connection.conn.set_stealth_timing_for_test(true, 5_000);
    let now = Instant::now();
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(10, &[0xDD; 8], None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });
    let with_role = |fec| crate::transport::SendInfo { fec, ..test_send_info() };
    for role in [crate::transport::FecRole::None, crate::transport::FecRole::Repair] {
        for _ in 0..64 {
            connection.reorder_window_tick(&with_role(role), now);
        }
        assert!(connection.bulk_window_release.get().is_none(), "{role:?}");
    }

    // A random hold can be zero, so one of many draws must arm the window.
    let source = with_role(crate::transport::FecRole::Source { sequence: 0 });
    let edge = (0..64)
        .find_map(|_| {
            connection.reorder_window_tick(&source, now);
            connection.bulk_window_release.get()
        })
        .expect("a burst of protected packets must arm the gather window");
    assert!(edge > now);
    assert!(edge - now <= Duration::from_micros(QuicFuscateConnection::REORDER_HOLD_MAX_US));
}

fn enqueue_dgrams(connection: &mut QuicFuscateConnection, n: usize) {
    for _ in 0..n {
        connection.conn.dgram_send_parts(b"", b"pressure-probe").expect("dgram enqueue");
    }
}

#[test]
fn deferral_window_skips_arm_under_dgram_pressure() {
    let mut connection = test_connection();
    connection.conn.set_external_pacing_for_test(false);
    connection.conn.set_stealth_timing_for_test(true, 5_000);
    let bulk = bulk_send_info();
    let now = Instant::now();
    connection.outgoing_fec_packets.push_back(OutgoingFecPacket {
        packet: fec_packet(10, &[0xDD; 8], None),
        send_info: test_send_info(),
        congestion_controlled: true,
        paired: false,
    });
    enqueue_dgrams(&mut connection, QuicFuscateConnection::WINDOW_PRESSURE_DEPTH);
    assert!(connection.gather_pressure());

    for _ in 0..64 {
        connection.reorder_window_tick(&bulk, now);
    }
    assert!(
        connection.bulk_window_release.get().is_none(),
        "a gathered train must FIFO-drain instead of arming another stall"
    );

    connection.stealth_window_tick(Some(now + Duration::from_millis(2)), now);
    assert!(
        connection.stealth_window_release.get().is_none(),
        "stealth jitter must not stall on top of an already-gathered train"
    );
}

#[test]
fn stealth_window_edge_opens_shared_quiet_phase() {
    let connection = test_connection();
    let now = Instant::now();
    let edge = now + Duration::from_millis(2);

    connection.stealth_window_tick(Some(edge), now);
    assert_eq!(connection.stealth_window_release.get(), Some(edge));

    connection.stealth_window_tick(Some(edge + Duration::from_millis(5)), edge);
    assert!(connection.stealth_window_release.get().is_none());
    assert!(connection.burst_draining.get());
    let quiet_until =
        connection.reorder_quiet_until.get().expect("stealth edge must share the quiet phase");
    assert!(quiet_until >= edge);

    connection.burst_draining.set(false);
    let mid_quiet = edge + Duration::from_nanos(500);
    assert!(mid_quiet < quiet_until);
    connection.stealth_window_tick(Some(mid_quiet + Duration::from_millis(5)), mid_quiet);
    assert!(
        connection.stealth_window_release.get().is_none(),
        "stealth must not punch through the shared quiet gap"
    );
}

#[test]
fn drain_budget_refills_under_dgram_pressure() {
    let mut connection = test_connection();
    connection.burst_draining.set(true);
    connection.drain_budget.set(0);
    enqueue_dgrams(&mut connection, 20);
    connection.refresh_drain_budget();
    assert_eq!(connection.drain_budget.get(), 20);
}

#[test]
fn open_window_aborts_when_dgram_queue_hits_abort_depth() {
    let mut connection = test_connection();
    let now = Instant::now();
    connection.bulk_window_release.set(Some(now + Duration::from_millis(5)));
    enqueue_dgrams(&mut connection, QuicFuscateConnection::WINDOW_ABORT_DEPTH);
    connection.maybe_abort_window_under_pressure(now);
    assert!(connection.bulk_window_release.get().is_none());
    assert!(connection.burst_draining.get());
    assert!(connection.drain_budget.get() > 0);
}

// ---- TODO-1061: Maybenot wire-defense adapter ----

/// Serialized pad-on-send machine shared with the runtime tests.
fn maybenot_pad_machine() -> String {
    super::maybenot::tests::machine_on_normal_sent(super::maybenot::tests::pad_action(false, 0.0))
}

fn maybenot_block_machine(duration_us: f64) -> String {
    super::maybenot::tests::machine_on_normal_sent(super::maybenot::tests::block_action(
        false,
        false,
        0.0,
        duration_us,
    ))
}

#[test]
fn maybenot_disabled_without_machine() {
    // No preset ships a machine: stealth-mode connections carry no
    // runtime unless the operator pins one.
    assert!(test_connection_with(StealthConfig::stealth()).maybenot.is_none());
    assert!(test_connection_with(StealthConfig::dynamic()).maybenot.is_none());
}

#[test]
fn maybenot_invalid_machine_fails_closed() {
    let mut cfg = StealthConfig::stealth();
    cfg.maybenot_machine = Some("not a serialized machine".to_string());
    let connection = test_connection_with(cfg);
    assert!(connection.maybenot.is_none(), "invalid machine must disable, not crash");
}

#[test]
fn maybenot_machine_ignored_outside_stealth_family() {
    for mut cfg in [StealthConfig::off(), StealthConfig::performance()] {
        cfg.maybenot_machine = Some(maybenot_pad_machine());
        let mode = cfg.mode;
        let connection = test_connection_with(cfg);
        assert!(connection.maybenot.is_none(), "{mode:?} must ignore a pinned machine");
    }
}

#[test]
fn maybenot_padding_drops_when_wire_budget_exhausted() {
    let mut cfg = StealthConfig::stealth();
    cfg.maybenot_machine = Some(maybenot_pad_machine());
    cfg.wire_cap_bytes_per_sec = 1;
    cfg.wire_cap_bytes_per_burst = 1;
    let mut connection = test_connection_with(cfg);
    connection.conn.set_wire_ledger(
        connection.stealth_manager.build_wire_ledger(crate::time_source::now_instant()),
    );

    let now = Instant::now();
    connection.maybenot.as_mut().expect("runtime").note_wire_sent(now);
    let before = crate::telemetry::MAYBENOT_PADDING_BUDGET_DROPPED.get();
    connection.maybenot_tick(now);

    assert_eq!(
        crate::telemetry::MAYBENOT_PADDING_BUDGET_DROPPED.get(),
        before + 1,
        "a matured pad over the cap is dropped, never emitted"
    );
    assert!(connection.maybenot.as_mut().expect("runtime").next_pending_pad(now).is_none());
}

#[test]
fn maybenot_block_clamps_to_pto_quarter() {
    let mut cfg = StealthConfig::stealth();
    cfg.maybenot_machine = Some(maybenot_block_machine(1_000_000.0));
    let mut connection = test_connection_with(cfg);
    let now = Instant::now();
    connection.maybenot.as_mut().expect("runtime").note_wire_sent(now);
    connection.maybenot_tick(now);

    let pto = connection.conn.current_pto_delay();
    let until =
        connection.maybenot.as_ref().expect("runtime").next_deadline().expect("block window armed");
    assert!(
        until.duration_since(now) <= pto / 4 + Duration::from_millis(1),
        "block window {:?} exceeds pto/4 ({pto:?})",
        until.duration_since(now)
    );
}

/// Paired fixture that keeps the server end so tests can make the client
/// receive a real datagram (and thereby a pending ACK).
fn test_connection_pair_with(
    stealth: StealthConfig,
) -> (QuicFuscateConnection, crate::transport::Connection) {
    use crate::transport::connection::{bench_paired_1rtt_connections, BenchConnectionPair};
    let BenchConnectionPair { client, server, .. } = bench_paired_1rtt_connections();
    let optimization_manager = test_packet_pool();
    let stealth_manager = Arc::new(StealthManager::new(
        stealth,
        Arc::clone(&optimization_manager),
        Arc::new(CryptoManager::new()),
    ));
    let connection = QuicFuscateConnection::new(ConnectionParams {
        clock: crate::time_source::ProtocolClock::default(),
        conn: Box::new(client),
        local_addr: "127.0.0.1:29101".parse().unwrap(),
        peer_addr: "127.0.0.1:29102".parse().unwrap(),
        host_header: String::new(),
        sni_host: None,
        qkey_auth_token_hex: None,
        stealth_manager,
        optimization_manager,
        fec_config: FecConfig::default(),
        tunnel_ingress_normalizer: PacketNormalizer::new(OsFingerprintProfile::Disabled),
        private_packet_protection_mode: qf_crypto::PacketProtectionMode::Auto,
        private_packet_protection_family: None,
        private_protocol_shape: crate::qftls::PrivateProtocolShape::canonical(),
    })
    .expect("test core TLS connection");
    (connection, server)
}

#[test]
fn maybenot_block_never_holds_pure_acks() {
    let mut cfg = StealthConfig::stealth();
    cfg.maybenot_machine = Some(maybenot_block_machine(1_000_000.0));
    let (mut connection, mut server) = test_connection_pair_with(cfg);
    let now = Instant::now();
    connection.maybenot.as_mut().expect("runtime").note_wire_sent(now);
    connection.maybenot_tick(now);
    assert!(connection.maybenot_blocks_send(now), "live block must gate data production");

    // A real received datagram leaves a pending ACK; pure-ACK output
    // must keep flowing inside the blocking window.
    server.stream_send(1, b"ack-me", true).expect("server stream data");
    let mut packet = [0u8; 1600];
    let (len, _) = server.send(&mut packet).expect("server datagram");
    connection.recv(&packet[..len]).expect("accepted datagram");
    assert!(
        connection.conn.has_pending_application_ack(),
        "accepted ack-eliciting datagram must leave a pending ACK"
    );
    assert!(!connection.maybenot_blocks_send(now), "pure-ACK output is never blocked");
}

#[test]
fn maybenot_send_and_emit_events_reach_runtime() {
    let mut cfg = StealthConfig::stealth();
    cfg.maybenot_machine = Some(maybenot_pad_machine());
    cfg.wire_cap_bytes_per_sec = 1_000_000;
    cfg.wire_cap_bytes_per_burst = 1_000_000;
    let mut connection = test_connection_with(cfg);
    connection.conn.set_wire_ledger(
        connection.stealth_manager.build_wire_ledger(crate::time_source::now_instant()),
    );
    let remaining = |connection: &mut QuicFuscateConnection| {
        connection
            .conn
            .wire_ledger_mut()
            .map(|ledger| ledger.remaining(crate::time_source::now_instant()))
            .expect("ledger")
    };
    let before = remaining(&mut connection);

    // Produce a real datagram through the sealed send path.
    connection.conn.stream_send(0, b"wire-event-payload", false).expect("stream data");
    let mut wire = vec![0u8; 1600];
    let (mut written, _) = connection.send_with_info(&mut wire).expect("send poll");
    // Traffic shaping may hold the first datagram back for a random, short time.
    for _ in 0..16 {
        if written > 0 {
            break;
        }
        let due = connection.next_send_deadline().expect("a held datagram reports its deadline");
        std::thread::sleep(due.saturating_duration_since(connection.clock.now()));
        written = connection.send_with_info(&mut wire).expect("due send poll").0;
    }
    assert!(written > 0, "stream data must produce a datagram");

    // NormalSent reached the machine: the zero-timeout pad action is now
    // armed - the runtime reports a deadline.
    assert!(
        connection.maybenot.as_ref().expect("runtime").next_deadline().is_some()
            || connection
                .maybenot
                .as_mut()
                .expect("runtime")
                .next_pending_pad(Instant::now())
                .is_some(),
        "send-path wire events must arm the machine"
    );

    // Maturing the pad spends the shared ledger (TODO-1052 authority).
    connection.maybenot_tick(Instant::now());
    let after = remaining(&mut connection);
    assert!(after < before, "maybenot pad must debit the shared ledger");
}

#[test]
fn maybenot_recv_events_reach_runtime() {
    use ::maybenot::action::Action;
    use ::maybenot::event::Event;
    use ::maybenot::state::{State, Trans};
    use enum_map::enum_map;

    // state0 --NormalRecv--> state1 (SendPadding): a received datagram
    // arms the pad deadline.
    let s0 = State::new(enum_map! {
        Event::NormalRecv => vec![Trans(1, 1.0)],
        _ => vec![],
    });
    let mut s1 = State::new(enum_map! { _ => vec![] });
    s1.action = Some(Action::SendPadding {
        bypass: false,
        replace: false,
        timeout: super::maybenot::tests::const_us(0.0),
        limit: None,
    });
    let mut cfg = StealthConfig::stealth();
    cfg.maybenot_machine = Some(super::maybenot::tests::generous_machine(vec![s0, s1]));
    let (mut connection, mut server) = test_connection_pair_with(cfg);

    // Peer emits real stream data; the client accepts the datagram.
    server.stream_send(1, b"peer-bytes", true).expect("server stream data");
    let mut packet = [0u8; 1600];
    let (len, _) = server.send(&mut packet).expect("server datagram");
    connection.recv(&packet[..len]).expect("accepted datagram");

    // TunnelRecv+NormalRecv armed the machine: a pad deadline exists.
    let rt = connection.maybenot.as_mut().expect("runtime");
    assert!(
        rt.next_deadline().is_some() || rt.next_pending_pad(Instant::now()).is_some(),
        "accepted datagrams must feed the machine"
    );
}

fn advanced_required_test_client(
    clock: crate::time_source::ProtocolClock,
) -> (QuicFuscateConnection, QuicFuscateConnection) {
    let (mut client, server) =
        test_tls_connection_pair(StealthConfig::default(), StealthConfig::default());
    client.clock = clock;
    client.set_private_packet_protection_policy(
        qf_crypto::PacketProtectionMode::AdvancedRequired,
        Some(qf_crypto::PrivateAeadFamily::Aegis128L),
    );
    client.set_authenticated_qkey_transcript_hash([0x42; 32]);
    (client, server)
}

#[test]
fn advanced_required_missing_family_fails_closed_immediately() {
    let (mut client, _server) =
        test_tls_connection_pair(StealthConfig::default(), StealthConfig::default());
    client.set_private_packet_protection_policy(
        qf_crypto::PacketProtectionMode::AdvancedRequired,
        None,
    );
    client.set_authenticated_qkey_transcript_hash([0x42; 32]);

    let error = client
        .private_packet_protection_control_tick()
        .expect_err("required policy without a family must fail closed");
    assert!(
        matches!(error, crate::error::ConnectionError::CryptoError(ref message) if message.contains("family")),
        "expected missing-family error, got {error}"
    );
}

#[test]
fn advanced_required_pending_control_deadline_fails_closed() {
    let manual = crate::time_source::test_support::ManualTimeSource::new(
        std::time::Instant::now(),
        std::time::SystemTime::now(),
    );
    let (mut client, _server) = advanced_required_test_client(
        crate::time_source::ProtocolClock::from_source(manual.clone()),
    );

    // No authenticated MASQUE control flow exists: the peer cannot negotiate.
    // The wait must start bounded instead of idling on standard protection.
    client
        .private_packet_protection_control_tick()
        .expect("first pending tick is still inside the deadline");
    assert!(client.private_required_pending_since.is_some());

    manual.advance(std::time::Duration::from_secs(11));
    let error = client
        .private_packet_protection_control_tick()
        .expect_err("unsupported peer must fail closed at the deadline");
    assert!(
        matches!(error, crate::error::ConnectionError::CryptoError(ref message) if message.contains("deadline")),
        "expected negotiation deadline error, got {error}"
    );
    assert!(!client.take_private_upgrade_activated());
    let failure = client.private_protection_failure().expect("the owner must learn about it");
    assert!(failure.contains("deadline"), "{failure}");
}

#[test]
fn advanced_required_runtime_deadline_terminates_negotiation() {
    let manual = crate::time_source::test_support::ManualTimeSource::new(
        std::time::Instant::now(),
        std::time::SystemTime::now(),
    );
    let (mut client, _server) = advanced_required_test_client(
        crate::time_source::ProtocolClock::from_source(manual.clone()),
    );

    // Inject the runtime shape `ensure` builds, created at the manual clock's now.
    let created_at = client.protocol_clock().now();
    let mut machine = crate::qftls::PrivateNegotiationMachine::new(
        qf_crypto::PacketProtectionMode::AdvancedRequired,
        crate::qftls::PrivateNegotiationRole::Client,
        Some(qf_crypto::PrivateAeadFamily::Aegis128L),
        7,
        1,
        b"h3".to_vec(),
        vec![1, 2, 3],
        vec![4, 5, 6],
        [0x44; crate::qftls::PRIVATE_HASH_LEN],
        [0x11; crate::qftls::PRIVATE_NONCE_LEN],
    )
    .expect("negotiation machine");
    machine.install_exporter_root(&[0x77; crate::qftls::PRIVATE_HASH_LEN]).expect("exporter root");
    machine.mark_authenticated().expect("authenticated state");
    client.private_packet_protection_runtime = Some(Arc::new(std::sync::Mutex::new(
        private_packet_protection::PrivatePacketProtectionRuntime::new(
            qf_crypto::PacketProtectionMode::AdvancedRequired,
            crate::qftls::PrivateNegotiationRole::Client,
            machine,
            created_at,
        ),
    )));

    manual.advance(std::time::Duration::from_secs(11));
    let error = client
        .private_packet_protection_control_tick()
        .expect_err("expired required negotiation must fail closed");
    assert!(
        matches!(error, crate::error::ConnectionError::CryptoError(ref message) if message.contains("deadline")),
        "expected negotiation deadline error, got {error}"
    );
    {
        let runtime = client.private_packet_protection_runtime.as_ref().expect("runtime");
        let runtime = runtime.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(runtime.machine().state(), crate::qftls::PrivateNegotiationState::Terminal);
    }

    // The negotiation reports the deadline once and is then terminal, while the
    // payload gate stays closed. Without a lasting failure the client would hang.
    let _ = client.private_packet_protection_control_tick();
    assert!(client.private_required_payload_gate_closed());
    let failure = client.private_protection_failure().expect("the failure must last");
    assert!(failure.contains("deadline"), "{failure}");
}

#[test]
fn auto_pending_control_deadline_keeps_standard_fallback() {
    let manual = crate::time_source::test_support::ManualTimeSource::new(
        std::time::Instant::now(),
        std::time::SystemTime::now(),
    );
    let (mut client, _server) =
        test_tls_connection_pair(StealthConfig::default(), StealthConfig::default());
    client.clock = crate::time_source::ProtocolClock::from_source(manual.clone());
    client.set_private_packet_protection_policy(
        qf_crypto::PacketProtectionMode::Auto,
        Some(qf_crypto::PrivateAeadFamily::Aegis128L),
    );
    client.set_authenticated_qkey_transcript_hash([0x42; 32]);

    client.private_packet_protection_control_tick().expect("auto pending tick");
    assert!(client.private_required_pending_since.is_none());
    manual.advance(std::time::Duration::from_secs(11));
    client
        .private_packet_protection_control_tick()
        .expect("auto keeps the unbounded standard fallback");
    assert!(client.private_protection_failure().is_none());
    assert!(!client.take_private_upgrade_activated());
}

#[test]
fn advanced_required_payload_gate_blocks_until_activation() {
    let (mut client, _server) =
        advanced_required_test_client(crate::time_source::ProtocolClock::global());
    assert!(client.private_required_payload_gate_closed());

    let ipv4_packet = [
        0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 0, 0,
    ];
    let error = client
        .send_tunnel_packet(0, &ipv4_packet)
        .expect_err("required policy must gate application payload pre-activation");
    assert_eq!(
        error,
        crate::error::ConnectionError::PrivatePayloadGateClosed,
        "expected gate error, got {error}"
    );
    let error = client
        .send_masque_downlink(&ipv4_packet)
        .expect_err("required policy must gate downlink payload pre-activation");
    assert_eq!(error, crate::error::ConnectionError::PrivatePayloadGateClosed);
}

#[test]
fn advanced_required_payload_gate_opens_after_owner_activation() {
    let (mut client, _server) =
        advanced_required_test_client(crate::time_source::ProtocolClock::global());
    let created_at = client.protocol_clock().now();
    let mut machine = crate::qftls::PrivateNegotiationMachine::new(
        qf_crypto::PacketProtectionMode::AdvancedRequired,
        crate::qftls::PrivateNegotiationRole::Client,
        Some(qf_crypto::PrivateAeadFamily::Aegis128L),
        7,
        1,
        b"h3".to_vec(),
        vec![1, 2, 3],
        vec![4, 5, 6],
        [0x44; crate::qftls::PRIVATE_HASH_LEN],
        [0x11; crate::qftls::PRIVATE_NONCE_LEN],
    )
    .expect("negotiation machine");
    machine.install_exporter_root(&[0x77; crate::qftls::PRIVATE_HASH_LEN]).expect("exporter root");
    machine.mark_authenticated().expect("authenticated state");
    let mut runtime = private_packet_protection::PrivatePacketProtectionRuntime::new(
        qf_crypto::PacketProtectionMode::AdvancedRequired,
        crate::qftls::PrivateNegotiationRole::Client,
        machine,
        created_at,
    );
    runtime.mark_owner_activation_attempted();
    client.private_packet_protection_runtime = Some(Arc::new(std::sync::Mutex::new(runtime)));

    assert!(
        !client.private_required_payload_gate_closed(),
        "gate must open permanently once the private owner is installed"
    );
}

#[test]
fn payload_gate_stays_open_for_standard_and_auto() {
    let (mut standard_client, _s) =
        test_tls_connection_pair(StealthConfig::default(), StealthConfig::default());
    standard_client
        .set_private_packet_protection_policy(qf_crypto::PacketProtectionMode::Standard, None);
    assert!(!standard_client.private_required_payload_gate_closed());

    let (mut auto_client, _s2) =
        test_tls_connection_pair(StealthConfig::default(), StealthConfig::default());
    auto_client.set_private_packet_protection_policy(
        qf_crypto::PacketProtectionMode::Auto,
        Some(qf_crypto::PrivateAeadFamily::Aegis128L),
    );
    assert!(
        !auto_client.private_required_payload_gate_closed(),
        "auto keeps its standard fallback: payload must never be gated"
    );
}

#[test]
fn emergency_rollback_to_standard_opens_gate_and_retires_negotiation() {
    let (mut client, _server) =
        advanced_required_test_client(crate::time_source::ProtocolClock::global());
    assert!(client.private_required_payload_gate_closed());
    let ipv4_packet = [
        0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0, 0, 0, 0, 0,
        0, 0,
    ];
    assert_eq!(
        client
            .send_tunnel_packet(0, &ipv4_packet)
            .expect_err("required policy gates payload pre-activation"),
        crate::error::ConnectionError::PrivatePayloadGateClosed
    );

    // Emergency rollback: the operator flips the policy to standards-only at
    // runtime - no binary downgrade, no reinstall (TODO-885 rollback gate).
    client.set_private_packet_protection_policy(qf_crypto::PacketProtectionMode::Standard, None);

    assert!(
        !client.private_required_payload_gate_closed(),
        "gate must open once the operator rolls back to standard"
    );
    let result = client.send_tunnel_packet(0, &ipv4_packet);
    assert!(
        !matches!(result, Err(crate::error::ConnectionError::PrivatePayloadGateClosed)),
        "payload must no longer be gated after rollback, got {result:?}"
    );
    client
        .private_packet_protection_control_tick()
        .expect("control tick stays clean after rollback");
}

#[test]
fn emergency_rollback_retires_inflight_negotiation_runtime() {
    let (mut client, _server) =
        advanced_required_test_client(crate::time_source::ProtocolClock::global());
    let created_at = client.protocol_clock().now();
    let mut machine = crate::qftls::PrivateNegotiationMachine::new(
        qf_crypto::PacketProtectionMode::AdvancedRequired,
        crate::qftls::PrivateNegotiationRole::Client,
        Some(qf_crypto::PrivateAeadFamily::Aegis128L),
        7,
        1,
        b"h3".to_vec(),
        vec![1, 2, 3],
        vec![4, 5, 6],
        [0x44; crate::qftls::PRIVATE_HASH_LEN],
        [0x11; crate::qftls::PRIVATE_NONCE_LEN],
    )
    .expect("negotiation machine");
    machine.install_exporter_root(&[0x77; crate::qftls::PRIVATE_HASH_LEN]).expect("exporter root");
    machine.mark_authenticated().expect("authenticated state");
    let runtime = private_packet_protection::PrivatePacketProtectionRuntime::new(
        qf_crypto::PacketProtectionMode::AdvancedRequired,
        crate::qftls::PrivateNegotiationRole::Client,
        machine,
        created_at,
    );
    client.private_packet_protection_runtime = Some(Arc::new(std::sync::Mutex::new(runtime)));

    client.set_private_packet_protection_policy(qf_crypto::PacketProtectionMode::Standard, None);

    {
        let runtime = client
            .private_packet_protection_runtime
            .as_ref()
            .expect("runtime still present")
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(
            runtime.mode(),
            qf_crypto::PacketProtectionMode::Standard,
            "rollback must retire the runtime mode so its deadline can never fire"
        );
        assert!(!runtime.negotiation_expired(std::time::Instant::now()));
    }
    client
        .private_packet_protection_control_tick()
        .expect("control tick stays clean after runtime rollback");
}

/// Two TLS-connected endpoints whose packets pass through the test, so each
/// case decides which client datagram is dropped, duplicated or reordered.
/// Application DATAGRAMs are never retransmitted by QUIC: a payload that
/// arrives although its packet was dropped can only come from FEC.
/// Both endpoints run on one manual clock. Time passes only for a shaping delay
/// and for each delivery, so a busy machine cannot fire an ACK or loss timer.
struct FecPair {
    client: QuicFuscateConnection,
    server: QuicFuscateConnection,
    time: Arc<crate::time_source::test_support::ManualTimeSource>,
    _time_guard: crate::time_source::TimeSourceTestGuard,
}

impl FecPair {
    const FILLER_LEN: usize = 40;

    fn new(stealth: StealthConfig) -> Self {
        Self::new_in_pool(stealth, test_packet_pool())
    }

    fn new_in_pool(stealth: StealthConfig, optimization_manager: Arc<OptimizationManager>) -> Self {
        let time = crate::time_source::test_support::ManualTimeSource::new(
            std::time::Instant::now(),
            std::time::SystemTime::now(),
        );
        let time_guard = crate::time_source::install_for_test(time.clone());
        let (mut client, mut server) =
            test_tls_connection_pair_with(stealth.clone(), stealth, optimization_manager, |wait| {
                time.advance(wait)
            });
        for endpoint in [&mut client, &mut server] {
            endpoint.conn.enable_datagrams(256, 256);
            endpoint.conn.set_stealth_timing_for_test(false, 0);
        }
        let mut pair = Self { client, server, time, _time_guard: time_guard };
        pair.settle();
        pair
    }

    /// Everything `endpoint` can put on the wire right now, in wire order.
    fn drain(
        time: &crate::time_source::test_support::ManualTimeSource,
        endpoint: &mut QuicFuscateConnection,
    ) -> Vec<Vec<u8>> {
        // Shaping only delays packets by some milliseconds. The bound keeps
        // recurring deadlines from holding the test.
        const LONGEST_HOLD: Duration = Duration::from_millis(100);
        let mut packets = Vec::new();
        let mut buffer = [0u8; 2048];
        let mut holds = 0;
        loop {
            let (length, _) = endpoint.send_with_info(&mut buffer).expect("send poll");
            if length > 0 {
                packets.push(buffer[..length].to_vec());
                holds = 0;
                continue;
            }
            // Every reason to hold a packet, but no recovery timer: that one
            // would add probes the test did not ask for.
            let now = endpoint.clock.now();
            let hold = [
                endpoint.next_outbound_release_deadline(),
                endpoint.conn.traffic_analysis_deadline(),
                endpoint.conn.handshake_send_ready_at(),
            ]
            .into_iter()
            .flatten()
            .filter(|release| *release > now && *release - now <= LONGEST_HOLD)
            .min();
            match hold {
                Some(release) if holds < 8 => {
                    holds += 1;
                    time.advance(release - now);
                }
                _ => return packets,
            }
        }
    }

    fn deliver(&mut self, packets: &[Vec<u8>]) {
        self.time.advance(Duration::from_micros(100));
        for packet in packets {
            let (from, to) = (self.client.local_addr, self.server.local_addr);
            self.server.recv_on_path_mut(&mut packet.clone(), from, to).expect("server receive");
        }
    }

    /// Return server feedback so the congestion window never limits a test.
    fn acknowledge(&mut self) {
        for mut packet in Self::drain(&self.time, &mut self.server) {
            let (from, to) = (self.server.local_addr, self.client.local_addr);
            self.client.recv_on_path_mut(&mut packet, from, to).expect("client receive");
        }
    }

    fn settle(&mut self) {
        for _ in 0..4 {
            let packets = Self::drain(&self.time, &mut self.client);
            self.deliver(&packets);
            self.acknowledge();
        }
    }

    /// Let the client send one repair for `every` sources and deliver what it
    /// announces.
    fn protect(&mut self, every: usize) {
        self.client.fec.transition_to_mode(crate::fec::FecMode::Streaming);
        self.client.fec.set_stream_every(every);
        self.settle();
    }

    fn unprotect(&mut self) {
        self.client.fec.transition_to_mode(crate::fec::FecMode::Zero);
        self.settle();
    }

    /// Packets of one application payload: its source first, then any repairs.
    fn send(&mut self, payload: &[u8]) -> Vec<Vec<u8>> {
        self.client.conn.dgram_send(payload).expect("queue payload");
        Self::drain(&self.time, &mut self.client)
    }

    /// Send one payload per window position and lose the sources in `lost`.
    fn send_window(&mut self, payloads: &[Vec<u8>], lost: &[usize]) {
        for (index, payload) in payloads.iter().enumerate() {
            let packets = self.send(payload);
            assert!(!packets.is_empty(), "payload {index} must leave the sender");
            self.deliver(&packets[usize::from(lost.contains(&index))..]);
            self.acknowledge();
        }
        self.settle();
    }

    /// Fill the open window with payloads that [`Self::received`] ignores.
    fn close_window(&mut self, window: usize) {
        self.send_window(&vec![vec![0; Self::FILLER_LEN]; window], &[]);
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.server.conn.dgram_recv_vec().ok())
            .filter(|payload| payload.len() != Self::FILLER_LEN)
            .collect()
    }
}

/// Distinct payloads of slightly different length, so a wrong symbol or a
/// wrong recovered length cannot go unnoticed.
fn fec_payloads(count: usize, length: usize) -> Vec<Vec<u8>> {
    (0..count).map(|index| vec![index as u8 + 1; length - index % 5]).collect()
}

fn assert_same_payloads(mut received: Vec<Vec<u8>>, expected: &[Vec<u8>]) {
    let mut expected = expected.to_vec();
    received.sort();
    expected.sort();
    assert_eq!(
        received.iter().map(|payload| (payload[0], payload.len())).collect::<Vec<_>>(),
        expected.iter().map(|payload| (payload[0], payload.len())).collect::<Vec<_>>()
    );
    assert_eq!(received, expected);
}

mod controller;
mod forged;
mod idle;
mod in_quic_fec;
mod shared_pool;

/// Time until a client has its tunnel, over a path that takes 50 ms each way and loses `loss` of the packets. Nothing waits
/// for a real clock.
fn login_time(loss: f64, seed: u64) -> Duration {
    use rand::{Rng, SeedableRng};
    const DELAY: Duration = Duration::from_millis(50);
    const LIMIT: Duration = Duration::from_secs(60);
    let time = crate::time_source::test_support::ManualTimeSource::new(
        std::time::Instant::now(),
        std::time::SystemTime::now(),
    );
    let _guard = crate::time_source::install_for_test(time.clone());
    let stealth = StealthConfig::default;
    let (client, server) = fresh_connection_pair(stealth(), stealth(), test_packet_pool());
    let mut ends = [client, server];
    for end in &mut ends {
        end.conn.enable_datagrams(256, 256);
        end.set_masque_datagram_cb(Arc::new(std::sync::Mutex::new(Box::new(|_: &[u8]| {}))));
    }
    let mut dice = rand::rngs::StdRng::seed_from_u64(seed);
    let mut wire: Vec<(std::time::Instant, usize, Vec<u8>)> = Vec::new();
    let start = ends[0].clock.now();
    let mut buffer = [0u8; 2048];
    let mut asked = false;
    let mut rounds = 0;
    loop {
        rounds += 1;
        assert!(rounds < 100_000, "the simulation makes no progress");
        let now = ends[0].clock.now();
        if now - start > LIMIT {
            return LIMIT;
        }
        while let Some(index) = wire.iter().position(|(at, ..)| *at <= now) {
            let (_, to, mut packet) = wire.remove(index);
            let (from, local) = (ends[1 - to].local_addr, ends[to].local_addr);
            let _ = ends[to].recv_on_path_mut(&mut packet, from, local);
        }
        if ends[0].conn.is_established() {
            if !asked {
                ends[0].ensure_http3_initialized().expect("HTTP/3");
                ends[0].ensure_masque_tunnel().expect("CONNECT-IP");
                asked = true;
            }
            ends[0].poll_http3().expect("client poll");
            if ends[0].masque_tunnel_established() {
                return now - start;
            }
        }
        if ends[1].conn.is_established() {
            ends[1].ensure_http3_initialized().expect("HTTP/3");
            ends[1].poll_http3().expect("server poll");
            ends[1].accept_peer_masque_tunnel().expect("response");
        }
        for (from, end) in ends.iter_mut().enumerate() {
            let mut sent = 0;
            while let Ok(length @ 1..) = end.send(&mut buffer) {
                sent += 1;
                assert!(sent < 200, "endless sending of {from}");
                if !dice.random_bool(loss) {
                    wire.push((now + DELAY, 1 - from, buffer[..length].to_vec()));
                }
            }
        }
        let next = wire
            .iter()
            .map(|(at, ..)| *at)
            .chain(ends.iter().filter_map(|end| end.next_send_deadline()))
            .min();
        let wait = next.map_or(Duration::from_millis(1), |at| at.saturating_duration_since(now));
        time.advance(wait.clamp(Duration::from_millis(1), Duration::from_millis(20)));
    }
}

/// Every eighth login once waited for ever on such a path. An ACK of a mere probe made the client drop the keys that Finished
/// needed, and the first missing packet of an ACK counted as received, so what it carried was not sent a third time.
#[test]
fn a_login_survives_lost_packets() {
    let mut times: Vec<_> = (0..60).map(|seed| login_time(0.1, seed)).collect();
    times.sort();
    assert!(times[59] < Duration::from_secs(60), "{times:?}");
    assert!(times[30] < Duration::from_millis(900), "{times:?}");
    assert!(times[54] < Duration::from_secs(3), "{times:?}");
}
