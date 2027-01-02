// ============================================================================
// Inline unit tests - no real network or TLS required.
//
// All tests construct a Connection via new_with_role() and exercise internal
// state directly. Private fields are accessible from this child module.
// ============================================================================
use super::*;
use crate::error::ConnectionError;
use crate::transport::config::Config;
use crate::transport::DatagramClass;
use crate::transport::PROTOCOL_VERSION;

fn local() -> std::net::SocketAddr {
    "127.0.0.1:10000".parse().unwrap()
}
fn peer() -> std::net::SocketAddr {
    "127.0.0.1:10001".parse().unwrap()
}
fn recv_info() -> RecvInfo {
    RecvInfo { from: peer(), to: local(), ecn: None }
}

fn pmtu_state(enabled: bool, policy: PmtuPolicy) -> PmtuState {
    PmtuState::new(enabled, policy).expect("valid test PMTU policy")
}

/// Minimal connection used across tests; does not require TLS or sockets.
fn make_conn() -> Connection {
    Connection::new_with_role(
        b"test_scid_0123456789",
        local(),
        peer(),
        Config::new_with_version(PROTOCOL_VERSION).unwrap(),
        false, // client
    )
    .expect("valid test connection configuration")
}

fn encode_transport_parameter(parameter_id: u64, value: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(value.len() + 16);
    let mut scratch = [0u8; 8];
    let id_len = qf_transport_pn::varint::write_varint(parameter_id, &mut scratch).unwrap();
    encoded.extend_from_slice(&scratch[..id_len]);
    let value_len =
        qf_transport_pn::varint::write_varint(value.len() as u64, &mut scratch).unwrap();
    encoded.extend_from_slice(&scratch[..value_len]);
    encoded.extend_from_slice(value);
    encoded
}

fn max_udp_payload_transport_parameter(value: u64) -> Vec<u8> {
    let mut encoded_value = [0u8; 8];
    let value_len = qf_transport_pn::varint::write_varint(value, &mut encoded_value).unwrap();
    encode_transport_parameter(0x03, &encoded_value[..value_len])
}

fn cid_transport_parameters(
    initial: &[u8],
    original: Option<&[u8]>,
    retry: Option<&[u8]>,
) -> Vec<u8> {
    let mut encoded = encode_transport_parameter(0x0f, initial);
    if let Some(original) = original {
        encoded.extend(encode_transport_parameter(0x00, original));
    }
    if let Some(retry) = retry {
        encoded.extend(encode_transport_parameter(0x10, retry));
    }
    encoded
}

#[test]
fn authenticated_cid_parameters_match_presence_values_and_retry_history() {
    let mut client = make_conn();
    client.set_original_dcid(ConnectionId::from_ref(b"original-cid"));
    client.peer_initial_scid = Some(ConnectionId::from_ref(b"server-scid"));
    let valid = cid_transport_parameters(b"server-scid", Some(b"original-cid"), None);
    assert_eq!(client.validate_peer_connection_ids(&valid), Ok(()));
    assert!(client.peer_cids_validated);
    assert!(!client.is_closed);

    let mut retried = make_conn();
    retried.set_original_dcid(ConnectionId::from_ref(b"original-cid"));
    retried.set_retry_source_cid(ConnectionId::from_ref(b"retry-scid"));
    retried.peer_initial_scid = Some(ConnectionId::from_ref(b"server-scid"));
    let valid_retry =
        cid_transport_parameters(b"server-scid", Some(b"original-cid"), Some(b"retry-scid"));
    assert_eq!(retried.validate_peer_connection_ids(&valid_retry), Ok(()));
    assert!(retried.peer_cids_validated);

    let mut zero_length = make_conn();
    zero_length.peer_initial_scid = Some(ConnectionId::default());
    zero_length.set_original_dcid(ConnectionId::default());
    assert_eq!(
        zero_length.validate_peer_connection_ids(&cid_transport_parameters(b"", Some(b""), None)),
        Ok(())
    );
    assert!(zero_length.peer_cids_validated);
}

#[test]
fn providerless_transport_never_reports_authenticated_readiness() {
    let mut connection = make_conn();
    connection.is_established = true;
    assert!(!connection.tls_handshake_complete());
    assert!(!connection.is_established());
    assert_eq!(connection.do_tls_handshake(None), Err(ConnectionError::InvalidState));

    let mut pair = super::bench_paired_1rtt_connections();
    pair.client.test_only_transport_fixture = false;
    pair.client.stream_send(0, b"application data", true).unwrap();
    let mut packet = [0u8; 2048];
    assert!(matches!(pair.client.send(&mut packet), Err(ConnectionError::Done)));
}

#[test]
fn invalid_authenticated_cid_parameters_queue_one_transport_parameter_close() {
    let valid = cid_transport_parameters(b"server-scid", Some(b"original-cid"), None);
    let mut duplicate = valid.clone();
    duplicate.extend(encode_transport_parameter(0x0f, b"server-scid"));
    let too_long = cid_transport_parameters(&[7; 21], Some(b"original-cid"), None);
    let cases = [
        ("missing initial", encode_transport_parameter(0x00, b"original-cid")),
        ("missing original", cid_transport_parameters(b"server-scid", None, None)),
        ("wrong initial", cid_transport_parameters(b"other-scid", Some(b"original-cid"), None)),
        ("wrong original", cid_transport_parameters(b"server-scid", Some(b"other-cid"), None)),
        (
            "unsolicited retry",
            cid_transport_parameters(b"server-scid", Some(b"original-cid"), Some(b"retry-scid")),
        ),
        ("duplicate", duplicate),
        ("truncated", vec![0x0f, 0x0a, 0x01]),
        ("oversized", too_long),
    ];
    for (name, parameters) in cases {
        let mut client = make_conn();
        client.set_original_dcid(ConnectionId::from_ref(b"original-cid"));
        client.peer_initial_scid = Some(ConnectionId::from_ref(b"server-scid"));
        assert!(client.validate_peer_connection_ids(&parameters).is_err(), "{name}");
        assert!(!client.peer_cids_validated, "{name}");
        assert_eq!(
            client
                .pending_control
                .iter()
                .filter(|frame| matches!(
                    frame,
                    Frame::ConnectionClose { error_code, .. }
                        if *error_code == super::super::version::TRANSPORT_PARAMETER_ERROR_CODE
                ))
                .count(),
            1,
            "{name}"
        );
    }

    for (name, parameters) in [
        ("missing retry", cid_transport_parameters(b"server-scid", Some(b"original-cid"), None)),
        (
            "wrong retry",
            cid_transport_parameters(b"server-scid", Some(b"original-cid"), Some(b"wrong-scid")),
        ),
    ] {
        let mut client = make_conn();
        client.set_original_dcid(ConnectionId::from_ref(b"original-cid"));
        client.set_retry_source_cid(ConnectionId::from_ref(b"retry-scid"));
        client.peer_initial_scid = Some(ConnectionId::from_ref(b"server-scid"));
        assert!(client.validate_peer_connection_ids(&parameters).is_err(), "{name}");
        assert!(client.is_closed, "{name}");
    }

    for forbidden in [0x00, 0x02, 0x0d, 0x10] {
        let mut server = Connection::new_with_role(
            b"server-scid",
            local(),
            peer(),
            Config::new_with_version(PROTOCOL_VERSION).unwrap(),
            true,
        )
        .unwrap();
        server.peer_initial_scid = Some(ConnectionId::from_ref(b"client-scid"));
        let mut parameters = cid_transport_parameters(b"client-scid", None, None);
        parameters.extend(encode_transport_parameter(forbidden, b"forbidden"));
        assert!(server.validate_peer_connection_ids(&parameters).is_err());
        assert!(server.is_closed);
    }
}

fn enable_test_traffic_analysis(
    connection: &mut Connection,
    mode: crate::transport::config::TrafficAnalysisDefense,
    rate_pps: u32,
    target_size: u32,
) -> Instant {
    let constant_rate =
        matches!(mode, crate::transport::config::TrafficAnalysisDefense::ConstantRate);
    connection.config.set_traffic_analysis_defense(mode);
    connection.config.set_chaff_size_bytes(target_size);
    connection.pmtu = pmtu_state(false, PmtuPolicy::default());
    connection.traffic_analysis = Some(qf_stealth::TrafficAnalysisScheduler::with_lifecycle(
        rate_pps,
        target_size,
        true,
        constant_rate,
        Duration::from_secs(60),
        Duration::from_secs(5),
    ));
    connection.traffic_analysis_deadline().expect("established scheduler deadline")
}

#[test]
fn last_activity_marker_matches_the_heartbeat_activity_source() {
    let mut connection = make_conn();
    assert_eq!(connection.last_activity_marker(), connection.last_activity);

    connection.last_activity = Instant::now();
    assert_eq!(connection.last_activity_marker(), connection.last_activity);
}

/// Install a dummy 32-byte 1-RTT write secret so key_update() can toggle
/// key_phase without a real TLS handshake.
fn install_write_secret(c: &mut Connection) {
    c.crypto.write().write_secret_1rtt =
        Some(crate::secret::SecretBytes::new(vec![0u8; 32], "tls_1rtt_write_secret"));
}

struct FailingHeaderProtector;

impl crate::transport::packet::HeaderProtector for FailingHeaderProtector {
    fn new_mask(&self, _sample: &[u8]) -> Result<[u8; 5], ConnectionError> {
        Err(ConnectionError::CryptoError("injected header-protection failure".into()))
    }
}

fn make_v2_client() -> Connection {
    let mut config = Config::new_with_version(crate::transport::PROTOCOL_VERSION_V2).unwrap();
    config
        .set_supported_versions(vec![crate::transport::PROTOCOL_VERSION_V2, PROTOCOL_VERSION])
        .unwrap();
    let mut connection = Connection::new_with_role(b"client-scid", local(), peer(), config, false)
        .expect("valid test connection configuration");
    connection.set_initial_dcid(ConnectionId::from_ref(b"client-dcid"));
    connection
}

fn make_v2_server() -> Connection {
    let mut config = Config::new_with_version(crate::transport::PROTOCOL_VERSION_V2).unwrap();
    config
        .set_supported_versions(vec![crate::transport::PROTOCOL_VERSION_V2, PROTOCOL_VERSION])
        .unwrap();
    Connection::new_with_role(b"server-scid", local(), peer(), config, true)
        .expect("valid test server configuration")
}

fn retry_packet_for_test(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    original_dcid: &[u8],
) -> Vec<u8> {
    let header = packet::Header {
        ty: PacketType::Retry,
        version,
        dcid: dcid.to_vec(),
        scid: scid.to_vec(),
        pkt_num: 0,
        pkt_num_len: 0,
        token: Some(token.to_vec()),
        length: None,
        versions: None,
        key_phase: false,
    };
    let mut storage = [0u8; 256];
    let header_len = packet::format_header(&header, &mut storage).unwrap();
    let mut retry = storage[..header_len].to_vec();
    packet::append_retry_tag(&mut retry, original_dcid, version).unwrap();
    retry
}

fn assert_retry_discarded(mut client: Connection, mut retry: Vec<u8>) {
    let dcid = client.dcid;
    let token = client.config.initial_token.clone();
    let next_pns = client.next_send_pn_by_space;
    let tracked = client.recovery.tracked_sent_pns(recovery::PacketSpace::Initial);
    let bytes_in_flight = client.recovery.bytes_in_flight;
    let cwnd = client.recovery.cwnd;
    let pto_count = client.recovery.pto_count;
    let deadline = client.recovery_deadline();
    let received_non_vn_packet = client.received_non_vn_packet;
    let retry_accepted = client.retry_accepted;
    let recv_count = client.stats.recv;
    let recv_bytes = client.stats.recv_bytes;
    let len = retry.len();

    assert_eq!(client.recv(&mut retry, &recv_info()), Ok(len));
    assert_eq!(client.dcid, dcid);
    assert_eq!(client.config.initial_token, token);
    assert_eq!(client.next_send_pn_by_space, next_pns);
    assert_eq!(client.recovery.tracked_sent_pns(recovery::PacketSpace::Initial), tracked);
    assert_eq!(client.recovery.bytes_in_flight, bytes_in_flight);
    assert_eq!(client.recovery.cwnd, cwnd);
    assert_eq!(client.recovery.pto_count, pto_count);
    assert_eq!(client.recovery_deadline(), deadline);
    assert_eq!(client.received_non_vn_packet, received_non_vn_packet);
    assert_eq!(client.retry_accepted, retry_accepted);
    assert_eq!(client.stats.recv, recv_count);
    assert_eq!(client.stats.recv_bytes, recv_bytes);
    assert!(client.local_error.is_none());
}

fn assert_reno_window_grows(connection: &mut Connection) {
    let initial_cwnd = connection.recovery.cwnd;
    let now = Instant::now();
    connection.recovery.on_packet_sent(1, 1200, now);
    connection.recovery.on_ack(1200, now);
    assert!(
        connection.recovery.cwnd > initial_cwnd,
        "configured Reno controller must grow its live congestion window after an ACK"
    );
}

#[test]
fn configured_reno_controller_drives_live_connection() {
    let mut config = Config::new_with_version(PROTOCOL_VERSION).unwrap();
    config.set_cc_algorithm(crate::transport::CongestionControlAlgorithm::Reno);
    let mut connection = Connection::new_with_role(b"client-scid", local(), peer(), config, false)
        .expect("valid test connection configuration");

    assert_reno_window_grows(&mut connection);
}

#[test]
fn version_negotiation_restart_preserves_configured_reno_controller() {
    let mut config = Config::new_with_version(crate::transport::PROTOCOL_VERSION_V2).unwrap();
    config
        .set_supported_versions(vec![crate::transport::PROTOCOL_VERSION_V2, PROTOCOL_VERSION])
        .unwrap();
    config.set_cc_algorithm(crate::transport::CongestionControlAlgorithm::Reno);
    let mut connection = Connection::new_with_role(b"client-scid", local(), peer(), config, false)
        .expect("valid test connection configuration");
    connection.set_initial_dcid(ConnectionId::from_ref(b"client-dcid"));

    let mut vn = packet::generate_version_negotiation_packet(
        &[],
        &[PROTOCOL_VERSION],
        connection.scid.as_ref(),
        connection.initial_dcid.as_ref(),
    )
    .expect("generate VN");
    assert_eq!(connection.recv(&mut vn, &recv_info()), Ok(vn.len()));
    assert_eq!(connection.config.version(), PROTOCOL_VERSION);
    assert_reno_window_grows(&mut connection);
}

#[test]
fn valid_vn_restarts_once_with_preferred_common_version_and_fresh_cids() {
    let mut client = make_v2_client();
    let original_scid = client.scid;
    let original_dcid = client.initial_dcid;
    client.recovery.on_packet_sent_in_space(
        recovery::PacketSpace::Application,
        0,
        1200,
        true,
        true,
        None,
        Instant::now(),
    );
    client.bytes_in_flight = 1200;
    let mut vn = packet::generate_version_negotiation_packet(
        &[],
        &[PROTOCOL_VERSION, super::super::version::generate_reserved_version()],
        original_scid.as_ref(),
        original_dcid.as_ref(),
    )
    .expect("generate VN");
    assert_eq!(client.recv(&mut vn, &recv_info()), Ok(vn.len()));
    assert_eq!(client.config.version(), PROTOCOL_VERSION);
    assert!(client.version_negotiation.reacted_to_vn);
    assert_ne!(client.scid, original_scid);
    assert_ne!(client.initial_dcid, original_dcid);
    assert!(client.recovery.tracked_sent_pns(recovery::PacketSpace::Application).is_empty());
    assert_eq!(client.bytes_in_flight, 0);

    let selected_scid = client.scid;
    let selected_dcid = client.initial_dcid;
    let mut second = packet::generate_version_negotiation_packet(
        &[],
        &[crate::transport::PROTOCOL_VERSION_V2],
        selected_scid.as_ref(),
        selected_dcid.as_ref(),
    )
    .expect("generate VN");
    assert_eq!(client.recv(&mut second, &recv_info()), Ok(second.len()));
    assert_eq!(client.config.version(), PROTOCOL_VERSION);
}

#[test]
fn version_negotiation_restart_restores_local_datagram_ceiling() {
    let mut client = make_v2_client();
    client.config.set_max_send_udp_payload_size(1500);
    client.dgram_send_max_size = 1413;

    let mut vn = packet::generate_version_negotiation_packet(
        &[],
        &[PROTOCOL_VERSION],
        client.scid.as_ref(),
        client.initial_dcid.as_ref(),
    )
    .expect("generate VN");
    assert_eq!(client.recv(&mut vn, &recv_info()), Ok(vn.len()));
    assert_eq!(client.dgram_send_max_size, 1500);
}

#[test]
fn peer_transport_limit_clamps_datagram_packetization() {
    let mut config = Config::new_with_version(PROTOCOL_VERSION).unwrap();
    config.set_max_send_udp_payload_size(1500);
    let mut connection = Connection::new_with_role(b"client-scid", local(), peer(), config, false)
        .expect("valid test connection configuration");

    assert_eq!(connection.dgram_send_max_size, 1500);
    connection
        .apply_peer_transport_limits(&max_udp_payload_transport_parameter(1413), true)
        .expect("valid peer max_udp_payload_size");
    assert_eq!(connection.dgram_send_max_size, 1413);
    // The negotiated UDP payload budget also carries the DATAGRAM frame
    // header, packet header fields, and the AEAD tag, so the largest
    // enqueueable payload is the peer limit minus that shared overhead.
    let overhead = 1usize + 2 + 1 + connection.dcid.as_ref().len() + 4 + 16;
    let fitting = connection.dgram_send_max_size - overhead;
    assert_eq!(connection.dgram_send(&vec![0u8; fitting]), Ok(()));
    assert_eq!(connection.dgram_send(&vec![0u8; fitting + 1]), Err(ConnectionError::InvalidState));
}

#[test]
fn authenticated_udp_limit_replaces_remembered_resumption_limit() {
    let mut config = Config::new_with_version(PROTOCOL_VERSION).unwrap();
    config.set_max_send_udp_payload_size(1500);
    let mut connection = Connection::new_with_role(b"client-scid", local(), peer(), config, false)
        .expect("valid test connection configuration");
    connection
        .apply_peer_transport_limits(&max_udp_payload_transport_parameter(1213), false)
        .expect("remembered 0-RTT limit");
    assert_eq!(connection.dgram_send_max_size, 1213);
    connection
        .apply_peer_transport_limits(&max_udp_payload_transport_parameter(1490), true)
        .expect("authenticated current limit");
    assert_eq!(connection.dgram_send_max_size, 1490);
    connection.apply_peer_transport_limits(&[], true).expect("default peer limit");
    assert_eq!(connection.dgram_send_max_size, 1500);
}

#[test]
fn peer_transport_limit_rejects_malformed_duplicate_and_out_of_range_parameters() {
    let mut connection = make_conn();
    let initial_max = connection.dgram_send_max_size;

    assert_eq!(
        connection.apply_peer_transport_limits(&[0x03, 0x02, 0x40], true),
        Err(ConnectionError::InvalidPacket)
    );
    assert_eq!(connection.dgram_send_max_size, initial_max);

    let mut duplicate = max_udp_payload_transport_parameter(1413);
    duplicate.extend(max_udp_payload_transport_parameter(1414));
    assert_eq!(
        connection.apply_peer_transport_limits(&duplicate, true),
        Err(ConnectionError::InvalidPacket)
    );
    assert_eq!(connection.dgram_send_max_size, initial_max);

    assert_eq!(
        connection.apply_peer_transport_limits(&max_udp_payload_transport_parameter(1199), true),
        Err(ConnectionError::InvalidPacket)
    );
    assert_eq!(connection.dgram_send_max_size, initial_max);
}

#[test]
fn initial_crypto_retention_limit_pauses_send_until_ack_without_losing_bytes() {
    use crate::crypto::aead::{Algorithm, KeyScheduleHooks, Level};

    let mut client = make_conn();
    let secret = [0x5Au8; 32];
    let limit = qf_transport_crypto_stream::MAX_CRYPTO_BUFFERED_BYTES;
    {
        let mut crypto = client.crypto.write();
        crypto
            .set_write_secret(Level::Initial, Algorithm::AES128_GCM, &secret)
            .expect("install Initial keys");
        crypto.crypto_initial.send(&vec![0xA5; limit]).expect("queue full CRYPTO range");
        crypto
            .crypto_initial
            .next_crypto_frame(limit)
            .expect("retain sent CRYPTO range")
            .expect("range available");
        crypto.crypto_initial.send(b"tail").expect("queue following range");
    }

    let mut packet = [0u8; 1500];
    for _ in 0..3 {
        assert!(matches!(client.send(&mut packet), Err(ConnectionError::Done)));
    }
    assert_eq!(client.next_send_pn_by_space[0], 0);
    assert_eq!(client.stats.sent, 0);
    assert_eq!(client.crypto.read().crypto_initial.unacked_bytes(), limit);
    assert!(client.crypto.read().crypto_initial.has_pending_send());

    client.crypto.write().crypto_initial.ack_crypto(0, limit as u64).expect("release capacity");
    let (length, _) = client.send(&mut packet).expect("send following CRYPTO range");
    assert_eq!(client.next_send_pn_by_space[0], 1);
    let (header, pn_offset) = packet::parse_header(&packet[..length], 0).expect("parse Initial");
    assert_eq!(header.ty, PacketType::Initial);
    let mut peer = packet::CryptoContext::default();
    peer.set_read_secret(Level::Initial, Algorithm::AES128_GCM, &secret)
        .expect("install peer Initial keys");
    let (_, pn_len) = packet::remove_hp(
        &mut packet[..length],
        peer.hp_initial_open.as_deref().expect("peer HP"),
        pn_offset,
    )
    .expect("remove Initial HP");
    let plaintext_end = packet::decrypt_payload(
        &mut packet[..length],
        0,
        pn_len,
        pn_offset + pn_len,
        peer.open_initial.as_deref().expect("peer AEAD"),
    )
    .expect("open resumed Initial");
    assert!(packet[pn_offset + pn_len..plaintext_end].windows(4).any(|bytes| bytes == b"tail"));
}

#[test]
fn valid_retry_adopts_cid_and_token_without_reusing_packet_numbers() {
    let mut client = make_conn();
    let original_dcid = ConnectionId::from_ref(b"original-dcid");
    let retry_scid = b"retry-scid";
    let token = vec![0x10, 0x20, 0x30, 0x40];
    client.set_initial_dcid(original_dcid);
    client.next_send_pn_by_space[0] = 9;
    client.recovery.on_packet_sent_in_space(
        recovery::PacketSpace::Initial,
        8,
        1200,
        true,
        true,
        Some((0, 10)),
        client.clock.now(),
    );
    client.bytes_in_flight = client.recovery.bytes_in_flight;
    client.recovery.pto_count = 3;
    client.pending_probe_spaces.push_back(recovery::PacketSpace::Initial);
    assert!(client.recovery_deadline().is_some());
    client.crypto.write().crypto_initial.send(b"retained crypto").unwrap();
    assert_eq!(
        client.next_crypto_frame(qf_transport_types::QuicEncryptionLevel::Initial, 64).unwrap(),
        Some((0, b"retained crypto".to_vec()))
    );

    let header = packet::Header {
        ty: PacketType::Retry,
        version: PROTOCOL_VERSION,
        dcid: client.scid.as_ref().to_vec(),
        scid: retry_scid.to_vec(),
        pkt_num: 0,
        pkt_num_len: 0,
        token: Some(token.clone()),
        length: None,
        versions: None,
        key_phase: false,
    };
    let mut storage = [0u8; 256];
    let header_len = packet::format_header(&header, &mut storage).expect("format Retry header");
    let mut retry = storage[..header_len].to_vec();
    packet::append_retry_tag(&mut retry, original_dcid.as_ref(), PROTOCOL_VERSION)
        .expect("append Retry integrity tag");

    let retry_len = retry.len();
    assert_eq!(client.recv(&mut retry, &recv_info()), Ok(retry_len));

    let expected_dcid = ConnectionId::from_ref(retry_scid);
    assert_eq!(client.config.initial_token, Some(token));
    assert_eq!(client.dcid, expected_dcid);
    assert!(client.retry_accepted);
    assert!(client.dest_cids.contains(&expected_dcid));
    assert_eq!(client.next_send_pn_by_space[0], 9);
    assert!(client.pkt_spaces[0].largest_recv.is_none());
    assert!(!client.recovery.tracks_sent_packet(recovery::PacketSpace::Initial, 8));
    assert_eq!(client.recovery.bytes_in_flight, 0);
    assert_eq!(client.bytes_in_flight, 0);
    assert_eq!(client.recovery.pto_count, 0);
    assert_eq!(client.recovery_deadline(), None);
    assert!(client.pending_probe_spaces.is_empty());
    assert_eq!(
        client.next_crypto_frame(qf_transport_types::QuicEncryptionLevel::Initial, 64).unwrap(),
        Some((0, b"retained crypto".to_vec()))
    );
}

#[test]
fn invalid_or_repeated_retry_is_discarded_without_connection_mutation() {
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        for case in [
            "invalid-tag",
            "truncated-tag",
            "empty-token",
            "wrong-dcid",
            "original-dcid-as-scid",
            "wrong-version",
        ] {
            let mut config = Config::new_with_version(version).unwrap();
            config.verify_peer = false;
            let mut client =
                Connection::new_client(b"retry-client-scid", local(), peer(), config).unwrap();
            let original_dcid = ConnectionId::from_ref(b"retry-original");
            client.set_initial_dcid(original_dcid);
            client.next_send_pn_by_space[0] = 1;
            client.recovery.on_packet_sent_in_space(
                recovery::PacketSpace::Initial,
                0,
                1200,
                true,
                true,
                Some((0, 10)),
                client.clock.now(),
            );
            let packet_version = if case == "wrong-version" {
                if version == PROTOCOL_VERSION {
                    crate::transport::PROTOCOL_VERSION_V2
                } else {
                    PROTOCOL_VERSION
                }
            } else {
                version
            };
            let dcid = if case == "wrong-dcid" {
                b"wrong-client".as_slice()
            } else {
                client.scid.as_ref()
            };
            let scid = if case == "original-dcid-as-scid" {
                original_dcid.as_ref()
            } else {
                b"retry-server-scid".as_slice()
            };
            let token = if case == "empty-token" { b"".as_slice() } else { b"token".as_slice() };
            let mut retry =
                retry_packet_for_test(packet_version, dcid, scid, token, original_dcid.as_ref());
            if case == "invalid-tag" {
                *retry.last_mut().unwrap() ^= 1;
            } else if case == "truncated-tag" {
                retry.truncate(6);
            }
            assert_retry_discarded(client, retry);
        }

        let mut config = Config::new_with_version(version).unwrap();
        config.verify_peer = false;
        let mut client =
            Connection::new_client(b"retry-client-scid", local(), peer(), config).unwrap();
        let original_dcid = ConnectionId::from_ref(b"retry-original");
        client.set_initial_dcid(original_dcid);
        let mut retry = retry_packet_for_test(
            version,
            client.scid.as_ref(),
            b"retry-server-scid",
            b"token",
            original_dcid.as_ref(),
        );
        assert_eq!(client.recv(&mut retry, &recv_info()), Ok(retry.len()));
        assert_retry_discarded(client, retry);

        let mut config = Config::new_with_version(version).unwrap();
        config.verify_peer = false;
        let mut client =
            Connection::new_client(b"retry-client-scid", local(), peer(), config).unwrap();
        client.set_initial_dcid(original_dcid);
        client.received_non_vn_packet = true;
        let retry = retry_packet_for_test(
            version,
            client.scid.as_ref(),
            b"retry-server-scid",
            b"token",
            original_dcid.as_ref(),
        );
        assert_retry_discarded(client, retry);
    }
}

#[test]
fn retry_requeues_early_stream_data_without_resetting_application_packet_numbers() {
    let mut client = make_conn();
    let original_dcid = ConnectionId::from_ref(b"retry-original");
    client.set_initial_dcid(original_dcid);
    client.config.enable_early_data = true;
    client.set_environment_snapshot(std::sync::Arc::new(crate::env_utils::EnvSnapshot::default()));
    client.enable_tls("retry-early-data-test").unwrap();
    assert_eq!(client.stream_send_replay_safe_0rtt(4, b"queued", true), Ok(6));
    assert!(client.has_sendable_early_stream_frame());
    let transmission_id = client
        .stage_stream_transmission(
            0,
            0,
            std::sync::Arc::<[u8]>::from(&b"early-data"[..]),
            false,
            true,
        )
        .unwrap();
    client.commit_stream_transmission(transmission_id, 7);
    client.zero_rtt_sent_pns.insert(7);
    client.next_send_pn_by_space[2] = 8;
    client.recovery.on_packet_sent_in_space(
        recovery::PacketSpace::Application,
        7,
        1200,
        true,
        true,
        None,
        client.clock.now(),
    );
    let mut retry = retry_packet_for_test(
        PROTOCOL_VERSION,
        client.scid.as_ref(),
        b"retry-server-scid",
        b"token",
        original_dcid.as_ref(),
    );

    assert_eq!(client.recv(&mut retry, &recv_info()), Ok(retry.len()));
    let transmission = client.stream_transmissions.get(&transmission_id).unwrap();
    assert_eq!(transmission.data.as_ref(), b"early-data");
    assert!(transmission.queued);
    assert!(!transmission.early_data);
    assert_eq!(transmission.active_packet, None);
    assert!(client.stream_retransmit_queue.contains(&transmission_id));
    assert!(client.zero_rtt_sent_pns.is_empty());
    assert!(client.retry_accepted);
    assert!(!client.has_sendable_early_stream_frame());
    assert_eq!(
        client.stream_send_replay_safe_0rtt(8, b"after retry", true),
        Err(ConnectionError::InvalidState)
    );
    assert!(!client.streams.contains_key(&8));
    assert!(client.stream_transmission_by_pn.is_empty());
    assert!(client.lost_stream_transmission_by_pn.is_empty());
    assert_eq!(client.next_send_pn_by_space[2], 8);
    assert_eq!(client.recovery.bytes_in_flight, 0);
    assert!(!client.recovery.tracks_sent_packet(recovery::PacketSpace::Application, 7));
}

#[test]
fn spoofed_or_original_version_vn_is_ignored() {
    let mut client = make_v2_client();
    let original_dcid = client.initial_dcid;
    let mut wrong_cid = packet::generate_version_negotiation_packet(
        &[],
        &[PROTOCOL_VERSION],
        b"wrong",
        original_dcid.as_ref(),
    )
    .expect("generate VN");
    assert_eq!(client.recv(&mut wrong_cid, &recv_info()), Ok(wrong_cid.len()));
    assert!(!client.version_negotiation.reacted_to_vn);

    let mut injected = packet::generate_version_negotiation_packet(
        &[],
        &[crate::transport::PROTOCOL_VERSION_V2, PROTOCOL_VERSION],
        client.scid.as_ref(),
        original_dcid.as_ref(),
    )
    .expect("generate VN");
    assert_eq!(client.recv(&mut injected, &recv_info()), Ok(injected.len()));
    assert!(!client.version_negotiation.reacted_to_vn);
    assert_eq!(client.config.version(), crate::transport::PROTOCOL_VERSION_V2);
}

#[test]
fn vn_without_common_version_terminates_connection() {
    let mut client = make_v2_client();
    let mut vn = packet::generate_version_negotiation_packet(
        &[],
        &[super::super::version::generate_reserved_version()],
        client.scid.as_ref(),
        client.initial_dcid.as_ref(),
    )
    .expect("generate VN");
    assert_eq!(client.recv(&mut vn, &recv_info()), Err(ConnectionError::VersionMismatch));
    assert!(client.is_closed);
}

#[test]
fn authenticated_version_information_rejects_injected_downgrade() {
    let mut client = make_v2_client();
    client.config.select_version(PROTOCOL_VERSION).unwrap();
    client.version_negotiation.chosen = PROTOCOL_VERSION;
    client.version_negotiation.negotiated = PROTOCOL_VERSION;
    client.version_negotiation.reacted_to_vn = true;
    let parameters = super::super::version::VersionInformation {
        chosen: PROTOCOL_VERSION,
        available: vec![crate::transport::PROTOCOL_VERSION_V2, PROTOCOL_VERSION],
    }
    .encode_parameter()
    .unwrap();

    assert!(client.validate_peer_version_information(Some(parameters)).is_err());
    assert!(client.pending_control.iter().any(|frame| matches!(
        frame,
        Frame::ConnectionClose { error_code, .. }
            if *error_code == super::super::version::VERSION_NEGOTIATION_ERROR_CODE
    )));
}

#[test]
fn v2_requires_authenticated_version_information() {
    let mut client = make_v2_client();
    assert!(client.validate_peer_version_information(Some(Vec::new())).is_err());
    assert!(client.is_closed);
}

#[test]
fn v2_server_rejects_missing_version_information_before_handshake_done() {
    let mut server = make_v2_server();
    assert_eq!(server.validate_peer_version_information(None), Ok(()));
    assert!(!server.version_negotiation.peer_information_validated);
    server.maybe_queue_handshake_done();
    assert!(!server.handshake_done_queued);
    assert!(!server.pending_control.iter().any(|frame| matches!(frame, Frame::HandshakeDone)));

    assert!(server.validate_peer_version_information(Some(Vec::new())).is_err());
    assert!(server.is_closed);
    assert!(!server.version_negotiation.peer_information_validated);
    assert!(!server.handshake_done_queued);
    assert!(server.pending_control.iter().any(|frame| matches!(
        frame,
        Frame::ConnectionClose { error_code, .. }
            if *error_code == super::super::version::VERSION_NEGOTIATION_ERROR_CODE
    )));
}

#[test]
fn v2_client_accepts_retiring_server_choice() {
    let mut client = make_v2_client();
    let parameters = super::super::version::VersionInformation {
        chosen: crate::transport::PROTOCOL_VERSION_V2,
        available: vec![PROTOCOL_VERSION],
    }
    .encode_parameter()
    .unwrap();
    assert_eq!(client.validate_peer_version_information(Some(parameters)), Ok(()));
}

#[test]
fn v2_version_information_rejects_malformed_duplicate_and_wrong_choice_on_both_roles() {
    let v2 = crate::transport::PROTOCOL_VERSION_V2;
    let valid = super::super::version::VersionInformation {
        chosen: v2,
        available: vec![v2, PROTOCOL_VERSION],
    }
    .encode_parameter()
    .unwrap();
    let wrong_choice = super::super::version::VersionInformation {
        chosen: PROTOCOL_VERSION,
        available: vec![v2, PROTOCOL_VERSION],
    }
    .encode_parameter()
    .unwrap();
    let mut duplicate = valid.clone();
    duplicate.extend_from_slice(&valid);
    let mut malformed = valid.clone();
    malformed.pop();

    for is_server in [false, true] {
        for (parameters, error_code) in [
            (Vec::new(), super::super::version::VERSION_NEGOTIATION_ERROR_CODE),
            (duplicate.clone(), super::super::version::TRANSPORT_PARAMETER_ERROR_CODE),
            (malformed.clone(), super::super::version::TRANSPORT_PARAMETER_ERROR_CODE),
            (wrong_choice.clone(), super::super::version::VERSION_NEGOTIATION_ERROR_CODE),
        ] {
            let mut connection = if is_server { make_v2_server() } else { make_v2_client() };
            assert!(connection.validate_peer_version_information(Some(parameters)).is_err());
            assert!(!connection.version_negotiation.peer_information_validated);
            assert!(connection.pending_control.iter().any(|frame| matches!(
                frame,
                Frame::ConnectionClose { error_code: actual, .. } if *actual == error_code
            )));
        }
    }
}

#[test]
fn v2_server_rejects_chosen_version_missing_from_client_available_versions() {
    let mut server = make_v2_server();
    let parameters = super::super::version::VersionInformation {
        chosen: crate::transport::PROTOCOL_VERSION_V2,
        available: vec![PROTOCOL_VERSION],
    }
    .encode_parameter()
    .unwrap();
    assert!(server.validate_peer_version_information(Some(parameters)).is_err());
    assert!(server.pending_control.iter().any(|frame| matches!(
        frame,
        Frame::ConnectionClose { error_code, .. }
            if *error_code == super::super::version::TRANSPORT_PARAMETER_ERROR_CODE
    )));
}

#[test]
fn v1_fallback_accepts_legacy_server_without_version_information() {
    let mut client = make_v2_client();
    client.config.select_version(PROTOCOL_VERSION).unwrap();
    client.version_negotiation.chosen = PROTOCOL_VERSION;
    client.version_negotiation.negotiated = PROTOCOL_VERSION;
    client.version_negotiation.reacted_to_vn = true;
    assert_eq!(client.validate_peer_version_information(Some(Vec::new())), Ok(()));
    assert!(client.version_negotiation.peer_information_validated);
}

/// Polling a finished handshake keeps the packet keys that the hot path loads.
/// Only a key update replaces them.
fn assert_handshake_work_ends(endpoint: &mut Connection) {
    assert!(endpoint.handshake_settled);
    let keys = endpoint.crypto_1rtt.load_full().expect("1-RTT keys");
    let payload_limit = endpoint.dgram_send_max_size;
    assert_eq!(endpoint.post_handshake_datagram_ready().map(drop), Ok(()));
    let polled = endpoint.crypto_1rtt.load_full().expect("1-RTT keys");
    assert!(std::sync::Arc::ptr_eq(&keys, &polled));
    assert_eq!(endpoint.dgram_send_max_size, payload_limit);

    endpoint.key_update().expect("key update");
    let updated = endpoint.crypto_1rtt.load_full().expect("1-RTT keys");
    assert!(!std::sync::Arc::ptr_eq(&keys, &updated));
}

fn complete_live_version_handshake(
    mut client: Connection,
    server_scid: &[u8],
    initial_key_dcid: &[u8],
    legacy_v1_server: bool,
) {
    let version = client.config.version;
    let client_addr = "127.0.0.1:29101".parse().unwrap();
    let server_addr = "127.0.0.1:29102".parse().unwrap();
    let mut server_config = Config::new_with_version(version).unwrap();
    server_config.verify_peer = false;
    let mut server = packet::accept(
        server_scid,
        Some(initial_key_dcid),
        server_addr,
        client_addr,
        &mut server_config,
    )
    .unwrap();
    server.set_destination_cid(client.scid);
    server.set_original_dcid(client.original_dcid);
    if let Some(retry_source_cid) = client.retry_source_cid {
        server.set_retry_source_cid(retry_source_cid);
    }

    let environment = std::sync::Arc::new(crate::env_utils::EnvSnapshot::default());
    if client.tls_provider.is_none() {
        client.set_environment_snapshot(std::sync::Arc::clone(&environment));
    }
    server.set_environment_snapshot(environment);
    if client.tls_provider.is_none() {
        client.enable_tls("version-information-test").unwrap();
    }
    server.enable_tls("version-information-test").unwrap();
    if legacy_v1_server {
        assert_eq!(version, PROTOCOL_VERSION);
        server.tls_provider = Some(
            crate::qftls::create_provider_for_version_with_ca_with_snapshot_and_clock_and_max_udp_payload(
                true,
                server.config.verify_peer,
                version,
                &[],
                server.config.verify_locations_file.as_deref(),
                &server.environment,
                &server.clock,
                server.config.max_udp_payload_size as usize,
                &qf_stealth::transport_params::HandshakeConnectionIds::server(
                    server.scid.as_ref(),
                    server.original_dcid.as_ref(),
                    server.retry_source_cid.as_ref().map(AsRef::as_ref),
                ),
                server.config.ech_config_list.as_deref(),
                false,
            )
            .unwrap(),
        );
    }
    let mut profile = crate::qftls::TlsProfile::chrome_130();
    profile.timing_jitter = None;
    profile.sni = Some("localhost".to_string());
    if client.tls_profile.is_none() {
        client.configure_tls(&profile, "localhost").unwrap();
    }
    server.configure_tls(&profile, "localhost").unwrap();

    let client_parameters = qf_stealth::transport_params::decode_transport_params(
        &client.tls_provider.as_ref().unwrap().get_quic_transport_params(),
    )
    .expect("parameters");
    let server_parameters = qf_stealth::transport_params::decode_transport_params(
        &server.tls_provider.as_ref().unwrap().get_quic_transport_params(),
    )
    .expect("parameters");
    let values = |parameters: &[(u64, Vec<u8>)], id: u64| -> Vec<Vec<u8>> {
        parameters
            .iter()
            .filter(|(parameter_id, _)| *parameter_id == id)
            .map(|(_, value)| value.clone())
            .collect()
    };
    assert_eq!(values(&client_parameters, 0x0f), vec![client.scid.to_vec()]);
    assert!(values(&client_parameters, 0x00).is_empty());
    assert!(values(&client_parameters, 0x10).is_empty());
    assert_eq!(values(&server_parameters, 0x0f), vec![server.scid.to_vec()]);
    assert_eq!(values(&server_parameters, 0x00), vec![client.original_dcid.to_vec()]);
    assert_eq!(
        values(&server_parameters, 0x10),
        client.retry_source_cid.map(|cid| vec![cid.to_vec()]).unwrap_or_default(),
    );

    let client_to_server = RecvInfo { from: client_addr, to: server_addr, ecn: None };
    let server_to_client = RecvInfo { from: server_addr, to: client_addr, ecn: None };
    let mut packet = [0u8; 4096];
    for _ in 0..64 {
        let mut progressed = false;
        match client.send(&mut packet) {
            Ok((len, _)) => {
                server.recv(&mut packet[..len], &client_to_server).unwrap();
                progressed = true;
            }
            Err(ConnectionError::Done) => {}
            Err(error) => panic!("v{version:x} client flight failed: {error:?}"),
        }
        match server.send(&mut packet) {
            Ok((len, _)) => {
                client.recv(&mut packet[..len], &server_to_client).unwrap();
                progressed = true;
            }
            Err(ConnectionError::Done) => {}
            Err(error) => panic!("v{version:x} server flight failed: {error:?}"),
        }
        if client.tls_handshake_complete() && server.tls_handshake_complete() {
            assert!(client.peer_cids_validated);
            assert!(server.peer_cids_validated);
            assert_eq!(client.dcid, ConnectionId::from_ref(server_scid));
            assert!(client.version_negotiation.peer_information_validated);
            assert!(server.version_negotiation.peer_information_validated);
            assert!(server.handshake_done_queued);
            for endpoint in [&mut client, &mut server] {
                assert_handshake_work_ends(endpoint);
            }
            return;
        }
        assert!(progressed, "v{version:x} handshake stalled");
    }
    panic!("v{version:x} handshake exceeded packet pump");
}

#[test]
fn live_v1_and_v2_tls_peers_validate_version_information_before_completion() {
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        let mut client_config = Config::new_with_version(version).unwrap();
        client_config.verify_peer = false;
        let mut client = Connection::new_client(
            b"version-client-scid",
            "127.0.0.1:29101".parse().unwrap(),
            "127.0.0.1:29102".parse().unwrap(),
            client_config,
        )
        .unwrap();
        let server_scid = b"version-server-scid";
        client.set_initial_dcid(ConnectionId::from_ref(server_scid));
        complete_live_version_handshake(client, server_scid, server_scid, false);
    }
}

#[test]
fn live_v2_to_v1_version_negotiation_validates_authenticated_server_versions() {
    for legacy_v1_server in [false, true] {
        let mut config = Config::new_with_version(crate::transport::PROTOCOL_VERSION_V2).unwrap();
        config
            .set_supported_versions(vec![crate::transport::PROTOCOL_VERSION_V2, PROTOCOL_VERSION])
            .unwrap();
        config.verify_peer = false;
        let mut client = Connection::new_client(
            b"version-client-scid",
            "127.0.0.1:29101".parse().unwrap(),
            "127.0.0.1:29102".parse().unwrap(),
            config,
        )
        .unwrap();
        client.set_initial_dcid(ConnectionId::from_ref(b"version-original"));
        let mut vn = packet::generate_version_negotiation_packet(
            &[],
            &[PROTOCOL_VERSION],
            client.scid.as_ref(),
            client.initial_dcid.as_ref(),
        )
        .unwrap();
        let from_server = RecvInfo {
            from: "127.0.0.1:29102".parse().unwrap(),
            to: "127.0.0.1:29101".parse().unwrap(),
            ecn: None,
        };
        assert_eq!(client.recv(&mut vn, &from_server), Ok(vn.len()));
        assert!(client.version_negotiation.reacted_to_vn);
        assert_eq!(client.config.version, PROTOCOL_VERSION);
        assert!(!client.version_negotiation.peer_information_validated);
        let server_scid = client.initial_dcid.to_vec();
        complete_live_version_handshake(client, &server_scid, &server_scid, legacy_v1_server);
    }
}

#[test]
fn live_v1_and_v2_retry_recover_after_a_lost_post_retry_initial() {
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        let mut config = Config::new_with_version(version).unwrap();
        config.verify_peer = false;
        let mut client = Connection::new_client(
            b"version-client-scid",
            "127.0.0.1:29101".parse().unwrap(),
            "127.0.0.1:29102".parse().unwrap(),
            config,
        )
        .unwrap();
        let original_dcid = ConnectionId::from_ref(b"version-original");
        client.set_initial_dcid(original_dcid);
        client.set_environment_snapshot(std::sync::Arc::new(
            crate::env_utils::EnvSnapshot::default(),
        ));
        client.enable_tls("version-retry-test").unwrap();
        let mut profile = crate::qftls::TlsProfile::chrome_130();
        profile.timing_jitter = None;
        profile.sni = Some("localhost".to_string());
        client.configure_tls(&profile, "localhost").unwrap();
        let mut initial = [0u8; 4096];
        let (initial_len, _) = client.send(&mut initial).expect("first v2 Initial flight");
        assert!(initial_len >= MIN_CLIENT_INITIAL_LEN);
        let next_initial_pn = client.next_send_pn_by_space[0];
        assert!(next_initial_pn > 0);
        assert!(client
            .recovery
            .tracks_sent_packet(recovery::PacketSpace::Initial, next_initial_pn - 1));
        let retry_scid = b"version-retry-scid";
        let header = packet::Header {
            ty: PacketType::Retry,
            version,
            dcid: client.scid.to_vec(),
            scid: retry_scid.to_vec(),
            pkt_num: 0,
            pkt_num_len: 0,
            token: Some(vec![0x10, 0x20, 0x30, 0x40]),
            length: None,
            versions: None,
            key_phase: false,
        };
        let mut storage = [0u8; 256];
        let header_len = packet::format_header(&header, &mut storage).unwrap();
        let mut retry = storage[..header_len].to_vec();
        packet::append_retry_tag(&mut retry, original_dcid.as_ref(), version).unwrap();
        let from_server = RecvInfo {
            from: "127.0.0.1:29102".parse().unwrap(),
            to: "127.0.0.1:29101".parse().unwrap(),
            ecn: None,
        };
        assert_eq!(client.recv(&mut retry, &from_server), Ok(retry.len()));
        assert_eq!(client.config.version, version);
        assert!(!client.version_negotiation.peer_information_validated);
        assert_eq!(client.initial_dcid, original_dcid);
        assert_eq!(client.dcid, ConnectionId::from_ref(retry_scid));
        assert_eq!(client.next_send_pn_by_space[0], next_initial_pn);
        assert!(!client
            .recovery
            .tracks_sent_packet(recovery::PacketSpace::Initial, next_initial_pn - 1));
        assert_eq!(client.recovery.bytes_in_flight, 0);
        assert_eq!(client.recovery_deadline(), None);
        let (dropped_len, _) = client.send(&mut initial).expect("requeued post-Retry Initial");
        assert!(dropped_len >= MIN_CLIENT_INITIAL_LEN);
        assert_eq!(client.next_send_pn_by_space[0], next_initial_pn + 1);
        assert!(client
            .recovery
            .tracks_sent_packet(recovery::PacketSpace::Initial, next_initial_pn));
        let deadline = client.recovery_deadline().expect("lost post-Retry Initial arms recovery");
        client.on_recovery_timeout(deadline);
        complete_live_version_handshake(client, b"server-initial-scid", retry_scid, false);
    }
}

/// The first packet carries the start and the end of the ClientHello, the next one its middle.
#[test]
fn a_client_hello_survives_the_loss_of_any_of_its_packets() {
    for browser in [qf_stealth::BrowserProfile::Chrome, qf_stealth::BrowserProfile::Firefox] {
        for lost in 1..=2 {
            let mut config = Config::new_with_version(PROTOCOL_VERSION).unwrap();
            config.verify_peer = false;
            let (local, peer) =
                ("127.0.0.1:29101".parse().unwrap(), "127.0.0.1:29102".parse().unwrap());
            let mut client =
                Connection::new_client(b"version-client-scid", local, peer, config).unwrap();
            client.set_initial_dcid(ConnectionId::from_ref(b"version-original"));
            client.set_environment_snapshot(std::sync::Arc::default());
            client.enable_tls("lost-hello-test").unwrap();
            let mut profile = crate::qftls::TlsProfile::chrome_130();
            profile.browser = browser;
            profile.timing_jitter = None;
            profile.groups.insert(0, 0x11ec);
            profile.groups.dedup();
            client.configure_tls(&profile, "localhost").unwrap();
            let mut packet = [0u8; 4096];
            client.send(&mut packet).expect("both ends");
            let [(start, head), (end, tail)] = client.client_hello_ends.expect("two parts");
            assert!(start == 0 && head < end && tail > 0, "{browser:?}");
            for _ in 1..lost {
                client.send(&mut packet).expect("the middle");
            }
            let deadline = client.recovery_deadline().expect("a lost packet arms recovery");
            client.on_recovery_timeout(deadline);
            assert_eq!(client.client_hello_ends, None, "sent again in parts of their own");
            complete_live_version_handshake(
                client,
                b"server-initial-scid",
                b"version-original",
                false,
            );
        }
    }
}

#[test]
fn live_server_initial_prevents_later_retry_on_both_versions() {
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        let client_addr = "127.0.0.1:29101".parse().unwrap();
        let server_addr = "127.0.0.1:29102".parse().unwrap();
        let mut client_config = Config::new_with_version(version).unwrap();
        client_config.verify_peer = false;
        let mut server_config = Config::new_with_version(version).unwrap();
        server_config.verify_peer = false;
        let mut client =
            Connection::new_client(b"retry-client-scid", client_addr, server_addr, client_config)
                .unwrap();
        let server_scid = b"retry-server-scid";
        client.set_initial_dcid(ConnectionId::from_ref(server_scid));
        let mut server = packet::accept(
            server_scid,
            Some(server_scid),
            server_addr,
            client_addr,
            &mut server_config,
        )
        .unwrap();
        server.set_destination_cid(client.scid);
        let environment = std::sync::Arc::new(crate::env_utils::EnvSnapshot::default());
        client.set_environment_snapshot(std::sync::Arc::clone(&environment));
        server.set_environment_snapshot(std::sync::Arc::clone(&environment));
        client.enable_tls("retry-after-initial").unwrap();
        server.enable_tls("retry-after-initial").unwrap();
        let mut profile = crate::qftls::TlsProfile::chrome_130();
        profile.timing_jitter = None;
        profile.sni = Some("localhost".to_string());
        client.configure_tls(&profile, "localhost").unwrap();
        server.configure_tls(&profile, "localhost").unwrap();
        let client_to_server = RecvInfo { from: client_addr, to: server_addr, ecn: None };
        let server_to_client = RecvInfo { from: server_addr, to: client_addr, ecn: None };
        let mut packet = [0u8; 4096];
        let (client_len, _) = client.send(&mut packet).unwrap();
        let mut client_initial = packet[..client_len].to_vec();
        server.recv(&mut packet[..client_len], &client_to_server).unwrap();
        let (server_len, _) = server.send(&mut packet).unwrap();
        client.recv(&mut packet[..server_len], &server_to_client).unwrap();
        assert!(client.received_non_vn_packet);
        assert_eq!(client.peer_initial_scid, Some(ConnectionId::from_ref(server_scid)));

        let mut second_config = Config::new_with_version(version).unwrap();
        second_config.verify_peer = false;
        let mut second_server = packet::accept(
            b"other-server-scid",
            Some(server_scid),
            server_addr,
            client_addr,
            &mut second_config,
        )
        .unwrap();
        second_server.set_destination_cid(client.scid);
        second_server.set_environment_snapshot(environment);
        second_server.enable_tls("different-initial-scid").unwrap();
        second_server.configure_tls(&profile, "localhost").unwrap();
        second_server.recv(&mut client_initial, &client_to_server).unwrap();
        let (second_len, _) = second_server.send(&mut packet).unwrap();
        let recv_before = client.stats.recv;
        // The mismatched Initial is dropped after the frame contract, but the
        // datagram carrying it is still fully consumed.
        assert_eq!(client.recv(&mut packet[..second_len], &server_to_client), Ok(second_len));
        assert_eq!(client.peer_initial_scid, Some(ConnectionId::from_ref(server_scid)));
        assert_eq!(client.dcid, ConnectionId::from_ref(server_scid));
        assert_eq!(client.stats.recv, recv_before);
        let retry = retry_packet_for_test(
            version,
            client.scid.as_ref(),
            b"late-retry-scid",
            b"token",
            client.initial_dcid.as_ref(),
        );
        assert_retry_discarded(client, retry);
    }
}

#[test]
fn live_v2_tls_rejects_missing_version_information_from_either_peer() {
    let version = crate::transport::PROTOCOL_VERSION_V2;
    for missing_from_client in [true, false] {
        let client_addr = "127.0.0.1:29101".parse().unwrap();
        let server_addr = "127.0.0.1:29102".parse().unwrap();
        let client_scid = b"version-client-scid";
        let server_scid = b"version-server-scid";
        let mut client_config = Config::new_with_version(version).unwrap();
        client_config.verify_peer = false;
        let mut server_config = Config::new_with_version(version).unwrap();
        server_config.verify_peer = false;
        let mut client =
            Connection::new_client(client_scid, client_addr, server_addr, client_config).unwrap();
        client.set_initial_dcid(ConnectionId::from_ref(server_scid));
        let mut server = packet::accept(
            server_scid,
            Some(server_scid),
            server_addr,
            client_addr,
            &mut server_config,
        )
        .unwrap();
        server.set_destination_cid(ConnectionId::from_ref(client_scid));
        let environment = std::sync::Arc::new(crate::env_utils::EnvSnapshot::default());
        client.set_environment_snapshot(std::sync::Arc::clone(&environment));
        server.set_environment_snapshot(environment);
        client.enable_tls("version-information-negative").unwrap();
        server.enable_tls("version-information-negative").unwrap();
        let sender = if missing_from_client { &mut client } else { &mut server };
        sender.tls_provider = Some(
            crate::qftls::create_provider_for_version_with_ca_with_snapshot_and_clock_and_max_udp_payload(
                sender.is_server,
                sender.config.verify_peer,
                version,
                &[],
                sender.config.verify_locations_file.as_deref(),
                &sender.environment,
                &sender.clock,
                sender.config.max_udp_payload_size as usize,
                &if sender.is_server {
                    qf_stealth::transport_params::HandshakeConnectionIds::server(
                        sender.scid.as_ref(),
                        sender.original_dcid.as_ref(),
                        sender.retry_source_cid.as_ref().map(AsRef::as_ref),
                    )
                } else {
                    qf_stealth::transport_params::HandshakeConnectionIds::client(
                        sender.scid.as_ref(),
                    )
                },
                sender.config.ech_config_list.as_deref(),
                false,
            )
            .unwrap(),
        );
        let mut profile = crate::qftls::TlsProfile::chrome_130();
        profile.timing_jitter = None;
        profile.sni = Some("localhost".to_string());
        client.configure_tls(&profile, "localhost").unwrap();
        server.configure_tls(&profile, "localhost").unwrap();

        let client_to_server = RecvInfo { from: client_addr, to: server_addr, ecn: None };
        let server_to_client = RecvInfo { from: server_addr, to: client_addr, ecn: None };
        let mut packet = [0u8; 4096];
        let mut rejected = false;
        for _ in 0..64 {
            match client.send(&mut packet) {
                Ok((len, _)) => match server.recv(&mut packet[..len], &client_to_server) {
                    Ok(_) => {}
                    Err(_) if missing_from_client => {
                        rejected = true;
                        break;
                    }
                    Err(error) => panic!("valid server rejected client flight: {error:?}"),
                },
                Err(ConnectionError::Done) => {}
                Err(error) => panic!("client flight failed before peer validation: {error:?}"),
            }
            match server.send(&mut packet) {
                Ok((len, _)) => match client.recv(&mut packet[..len], &server_to_client) {
                    Ok(_) => {}
                    Err(_) if !missing_from_client => {
                        rejected = true;
                        break;
                    }
                    Err(error) => panic!("valid client rejected server flight: {error:?}"),
                },
                Err(ConnectionError::Done) => {}
                Err(error) => panic!("server flight failed before peer validation: {error:?}"),
            }
        }
        assert!(rejected, "peer missing version_information was accepted");
        let receiver = if missing_from_client { &server } else { &client };
        assert!(receiver.is_closed);
        assert!(!receiver.version_negotiation.peer_information_validated);
        assert!(!receiver.tls_handshake_complete());
        assert!(receiver.pending_control.iter().any(|frame| matches!(
            frame,
            Frame::ConnectionClose { error_code, .. }
                if *error_code == super::super::version::VERSION_NEGOTIATION_ERROR_CODE
        )));
        if missing_from_client {
            assert!(!server.handshake_done_queued);
        }
        let (receiver, sender, close_info) = if missing_from_client {
            (&mut server, &mut client, server_to_client)
        } else {
            (&mut client, &mut server, client_to_server)
        };
        let (close_len, _) = receiver.send(&mut packet).expect("serialize version error close");
        sender.recv(&mut packet[..close_len], &close_info).expect("peer decrypts version error");
        assert!(matches!(
            sender.remote_error(),
            Some(ConnectionError::PeerConnectionClosed { error_code, .. })
                if *error_code == super::super::version::VERSION_NEGOTIATION_ERROR_CODE
        ));
    }
}

#[test]
fn live_v1_and_v2_tls_reject_wrong_cid_parameters_with_peer_received_close() {
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        for wrong_client_scid in [true, false] {
            let client_addr = "127.0.0.1:29101".parse().unwrap();
            let server_addr = "127.0.0.1:29102".parse().unwrap();
            let mut client_config = Config::new_with_version(version).unwrap();
            client_config.verify_peer = false;
            let mut server_config = Config::new_with_version(version).unwrap();
            server_config.verify_peer = false;
            let mut client =
                Connection::new_client(b"client-scid", client_addr, server_addr, client_config)
                    .unwrap();
            client.set_initial_dcid(ConnectionId::from_ref(b"original-dcid"));
            let mut server = packet::accept(
                b"server-scid",
                Some(b"original-dcid"),
                server_addr,
                client_addr,
                &mut server_config,
            )
            .unwrap();
            server.set_destination_cid(client.scid);
            let environment = std::sync::Arc::new(crate::env_utils::EnvSnapshot::default());
            client.set_environment_snapshot(std::sync::Arc::clone(&environment));
            server.set_environment_snapshot(environment);
            client.enable_tls("cid-parameter-negative").unwrap();
            server.enable_tls("cid-parameter-negative").unwrap();
            let sender = if wrong_client_scid { &mut client } else { &mut server };
            let wrong_ids = if wrong_client_scid {
                qf_stealth::transport_params::HandshakeConnectionIds::client(b"wrong-scid")
            } else {
                qf_stealth::transport_params::HandshakeConnectionIds::server(
                    sender.scid.as_ref(),
                    b"wrong-original",
                    None,
                )
            };
            sender.tls_provider = Some(
                crate::qftls::create_provider_for_version_with_ca_with_snapshot_and_clock_and_max_udp_payload(
                    sender.is_server,
                    false,
                    version,
                    &super::super::version::VersionInformation {
                        chosen: version,
                        available: vec![version],
                    }
                    .encode_parameter()
                    .unwrap(),
                    None,
                    &sender.environment,
                    &sender.clock,
                    sender.config.max_udp_payload_size as usize,
                    &wrong_ids,
                    None,
                    false,
                )
                .unwrap(),
            );
            let mut profile = crate::qftls::TlsProfile::chrome_130();
            profile.timing_jitter = None;
            profile.sni = Some("localhost".to_string());
            client.configure_tls(&profile, "localhost").unwrap();
            server.configure_tls(&profile, "localhost").unwrap();

            let client_to_server = RecvInfo { from: client_addr, to: server_addr, ecn: None };
            let server_to_client = RecvInfo { from: server_addr, to: client_addr, ecn: None };
            let mut packet = [0u8; 4096];
            let mut rejected = false;
            for _ in 0..64 {
                match client.send(&mut packet) {
                    Ok((len, _)) => match server.recv(&mut packet[..len], &client_to_server) {
                        Ok(_) => {}
                        Err(_) if wrong_client_scid => {
                            rejected = true;
                            break;
                        }
                        Err(error) => panic!("valid client rejected: {error:?}"),
                    },
                    Err(ConnectionError::Done) => {}
                    Err(error) => panic!("client flight failed: {error:?}"),
                }
                match server.send(&mut packet) {
                    Ok((len, _)) => match client.recv(&mut packet[..len], &server_to_client) {
                        Ok(_) => {}
                        Err(_) if !wrong_client_scid => {
                            rejected = true;
                            break;
                        }
                        Err(error) => panic!("valid server rejected: {error:?}"),
                    },
                    Err(ConnectionError::Done) => {}
                    Err(error) => panic!("server flight failed: {error:?}"),
                }
            }
            assert!(rejected, "wrong CID parameter was accepted");
            let (receiver, sender, info) = if wrong_client_scid {
                (&mut server, &mut client, server_to_client)
            } else {
                (&mut client, &mut server, client_to_server)
            };
            assert!(receiver.is_closed);
            assert!(!receiver.tls_handshake_complete());
            assert!(!receiver.peer_cids_validated);
            let (close_len, _) = receiver.send(&mut packet).expect("serialize CID error close");
            sender.recv(&mut packet[..close_len], &info).expect("peer decrypts CID error close");
            assert!(matches!(
                sender.remote_error(),
                Some(ConnectionError::PeerConnectionClosed { error_code, .. })
                    if *error_code == super::super::version::TRANSPORT_PARAMETER_ERROR_CODE
            ));
        }
    }
}

// ---- Priority 1: Flow Control ----------------------------------------

#[test]
fn flow_control_send_blocked_by_peer_max_data() {
    let mut c = make_conn();
    // Force connection window to 10 bytes - smaller than the send payload.
    c.peer_max_data = 10;
    let result = c.stream_send(0, &[0u8; 100], false);
    assert!(result.is_err(), "stream_send must fail when payload exceeds peer_max_data");
}

#[test]
fn flow_control_window_update_unblocks_send() {
    let mut c = make_conn();
    c.peer_max_data = 10;
    assert!(c.stream_send(0, &[0u8; 100], false).is_err(), "precondition: blocked");
    // Simulate peer sending MAX_DATA that opens the window.
    c.peer_max_data = 10_000;
    let sent = c.stream_send(0, &[0u8; 100], false).expect("should succeed after window update");
    assert_eq!(sent, 100);
}

#[test]
fn flow_control_data_blocked_frame_queued_on_block() {
    let mut c = make_conn();
    c.peer_max_data = 10;
    let _ = c.stream_send(0, &[0u8; 100], false);
    let has_data_blocked = c.pending_control.iter().any(|f| matches!(f, Frame::DataBlocked { .. }));
    assert!(
        has_data_blocked,
        "DataBlocked frame must be queued when connection window is exhausted"
    );
}

#[test]
fn repeated_connection_window_blocks_coalesce() {
    let mut c = make_conn();
    c.peer_max_data = 10;
    for _ in 0..8 {
        assert!(c.stream_send(0, &[0u8; 100], false).is_err());
    }

    assert_eq!(
        c.pending_control.iter().filter(|frame| matches!(frame, Frame::DataBlocked { .. })).count(),
        1,
        "retries in one connection window must retain one DataBlocked frame"
    );
}

#[test]
fn flow_control_stream_window_blocks_independently() {
    let mut c = make_conn();
    // Connection window is generous; stream window is the bottleneck.
    c.peer_max_data = 10_000;
    // Create the stream entry with a send call that succeeds, then tighten stream window.
    c.stream_send(0, b"", false).ok();
    if let Some(s) = c.streams.get_mut(&0) {
        s.max_stream_data_tx = 5;
    }
    let result = c.stream_send(0, &[0u8; 100], false);
    assert!(
        result.is_err(),
        "stream_send must fail when payload exceeds per-stream max_stream_data_tx"
    );
}

#[test]
fn flow_control_stream_data_blocked_frame_queued() {
    let mut c = make_conn();
    c.peer_max_data = 10_000;
    c.stream_send(0, b"", false).ok();
    if let Some(s) = c.streams.get_mut(&0) {
        s.max_stream_data_tx = 5;
    }
    let _ = c.stream_send(0, &[0u8; 100], false);
    let has_stream_blocked =
        c.pending_control.iter().any(|f| matches!(f, Frame::StreamDataBlocked { .. }));
    assert!(
        has_stream_blocked,
        "StreamDataBlocked frame must be queued when stream window is exhausted"
    );
}

#[test]
fn repeated_stream_window_blocks_coalesce_per_stream() {
    let mut c = make_conn();
    c.peer_max_data = 10_000;
    c.stream_send(0, b"", false).ok();
    if let Some(s) = c.streams.get_mut(&0) {
        s.max_stream_data_tx = 5;
    }
    for _ in 0..8 {
        assert!(c.stream_send(0, &[0u8; 100], false).is_err());
    }

    assert_eq!(
        c.pending_control
            .iter()
            .filter(|frame| matches!(frame, Frame::StreamDataBlocked { stream_id: 0, .. }))
            .count(),
        1,
        "retries in one stream window must retain one StreamDataBlocked frame"
    );
}

#[test]
fn pending_control_coalesces_latest_window_updates() {
    let mut c = make_conn();
    Connection::queue_control_frame(&mut c.pending_control, Frame::MaxData { max: 100 });
    Connection::queue_control_frame(&mut c.pending_control, Frame::MaxData { max: 200 });
    Connection::queue_control_frame(
        &mut c.pending_control,
        Frame::MaxStreamData { stream_id: 4, max: 10 },
    );
    Connection::queue_control_frame(
        &mut c.pending_control,
        Frame::MaxStreamData { stream_id: 4, max: 20 },
    );
    Connection::queue_control_frame(
        &mut c.pending_control,
        Frame::MaxStreamData { stream_id: 8, max: 30 },
    );

    assert_eq!(
        c.pending_control.iter().filter(|frame| matches!(frame, Frame::MaxData { .. })).count(),
        1
    );
    assert_eq!(
        c.pending_control
            .iter()
            .filter(|frame| matches!(frame, Frame::MaxStreamData { stream_id: 4, .. }))
            .count(),
        1
    );
    assert!(c.pending_control.iter().any(|frame| matches!(frame, Frame::MaxData { max: 200 })));
    assert!(c
        .pending_control
        .iter()
        .any(|frame| matches!(frame, Frame::MaxStreamData { stream_id: 4, max: 20 })));
    assert!(c
        .pending_control
        .iter()
        .any(|frame| matches!(frame, Frame::MaxStreamData { stream_id: 8, max: 30 })));
}

#[test]
fn pending_control_is_bounded_and_preserves_close_admission() {
    let mut c = make_conn();
    for probe in 0..(MAX_PENDING_CONTROL_FRAMES + 32) {
        Connection::queue_control_frame(
            &mut c.pending_control,
            Frame::Ping { mtu_probe: Some(probe) },
        );
    }
    assert_eq!(c.pending_control.len(), MAX_PENDING_CONTROL_FRAMES);

    Connection::queue_control_frame(
        &mut c.pending_control,
        Frame::ApplicationClose {
            error_code: 7,
            reason: std::borrow::Cow::Owned(b"overload".to_vec()),
        },
    );
    assert_eq!(c.pending_control.len(), MAX_PENDING_CONTROL_FRAMES);
    assert!(c
        .pending_control
        .iter()
        .any(|frame| matches!(frame, Frame::ApplicationClose { error_code: 7, .. })));
}

// ---- Priority 2: State Transitions ------------------------------------

#[test]
fn close_sets_closed_and_draining() {
    let mut c = make_conn();
    assert!(!c.is_closed(), "must not be closed initially");
    assert!(!c.is_draining, "must not be draining initially");
    c.close(true, 0, b"done").unwrap();
    assert!(c.is_closed(), "is_closed must be true after close()");
    assert!(c.is_draining, "is_draining must be true after close()");
}

#[test]
fn close_queues_application_close_frame() {
    let mut c = make_conn();
    c.close(true, 42, b"reason").unwrap();
    let has_app_close = c
        .pending_control
        .iter()
        .any(|f| matches!(f, Frame::ApplicationClose { error_code: 42, .. }));
    assert!(has_app_close, "close(app=true) must queue ApplicationClose frame");
}

#[test]
fn on_timeout_closes_connection_and_sets_timeout_error() {
    let mut c = make_conn();
    assert!(!c.is_draining());
    assert!(!c.is_timed_out());
    c.on_timeout();
    assert!(c.is_closed(), "idle timeout must make the connection reapable");
    assert!(c.is_draining(), "on_timeout() must set is_draining");
    assert!(c.is_timed_out(), "on_timeout() must make is_timed_out() return true");
    assert_eq!(c.local_error, Some(ConnectionError::Timeout));
}

#[test]
fn local_error_preserves_first_tls_provider_failure() {
    let mut c = make_conn();
    let provider_error = ConnectionError::TlsError("provider failure".to_string());
    c.record_local_error(provider_error.clone());
    c.record_local_error(ConnectionError::Transport("later shutdown error".to_string()));

    assert_eq!(c.local_error, Some(provider_error.clone()));
    assert_eq!(c.error(), Some(&provider_error));
}

/// Terminal timeout must retire recovery state, not only the connection's own counters.
/// A terminal close must not sit behind ordinary control traffic.
#[test]
fn queued_close_stages_ahead_of_ack_eliciting_control_frames() {
    let mut c = make_conn();

    c.pending_control.push_back(Frame::Ping { mtu_probe: None });
    c.pending_control.push_back(Frame::MaxData { max: 1_000_000 });
    c.pending_control.push_back(Frame::ConnectionClose {
        error_code: 0,
        frame_type: 0,
        reason: std::borrow::Cow::Borrowed(&[]),
    });
    c.pending_control.push_back(Frame::Ping { mtu_probe: None });

    let mut out = [0u8; 512];
    let staged =
        c.stage_pending_control_frames(&mut out, 0, true, &[]).expect("bypass stage must succeed");

    assert!(staged.end > 0, "the close must be framed under congestion bypass");
    assert!(
        !staged.ack_eliciting,
        "congestion bypass must not emit unrelated ack-eliciting control frames"
    );
    assert_eq!(staged.indices, vec![2]);
    assert!(staged.terminal_close);
    assert_eq!(c.pending_control.len(), 4, "framing must not consume the close");
    assert!(matches!(c.pending_control.front(), Some(Frame::Ping { .. })));
}

/// Wire priority must preserve queue order without mutating the queue.
#[test]
fn staged_close_preserves_the_order_of_remaining_control_frames() {
    let mut c = make_conn();
    c.pending_control.push_back(Frame::MaxData { max: 1 });
    c.pending_control.push_back(Frame::MaxData { max: 2 });
    c.pending_control.push_back(Frame::ApplicationClose {
        error_code: 7,
        reason: std::borrow::Cow::Borrowed(&[]),
    });
    c.pending_control.push_back(Frame::MaxData { max: 3 });

    let mut out = [0u8; 512];
    let staged = c.stage_pending_control_frames(&mut out, 0, false, &[]).expect("stage controls");
    assert_eq!(staged.indices, vec![2, 0, 1, 3]);
    assert!(matches!(c.pending_control.front(), Some(Frame::MaxData { max: 1 })));
    let remaining: Vec<u64> = c
        .pending_control
        .iter()
        .filter_map(|f| match f {
            Frame::MaxData { max } => Some(*max),
            _ => None,
        })
        .collect();
    assert_eq!(remaining, vec![1, 2, 3], "non-close frames keep their relative order");

    let second = c.stage_pending_control_frames(&mut out, 0, false, &[]).expect("repeat stage");
    assert_eq!(second.indices, staged.indices);
}

#[test]
fn on_timeout_retires_recovery_state_and_is_idempotent() {
    let mut conn = make_conn();
    conn.bytes_in_flight = 4800;

    conn.on_timeout();

    assert!(conn.is_closed, "terminal timeout closes the connection");
    assert!(conn.is_draining);
    assert_eq!(conn.bytes_in_flight, 0);
    assert_eq!(
        conn.recovery.bytes_in_flight, 0,
        "recovery in-flight accounting must be retired with the connection"
    );
    assert_eq!(conn.recovery.pto_count, 0, "no PTO backoff survives a terminal timeout");

    // A repeated timeout must not double-count or resurrect state.
    let lost_before = conn.stats.lost;
    conn.on_timeout();
    assert_eq!(conn.bytes_in_flight, 0);
    assert_eq!(conn.recovery.bytes_in_flight, 0);
    assert_eq!(
        conn.stats.lost, lost_before,
        "a second terminal timeout must not count another in-flight loss"
    );
}

#[test]
fn on_timeout_clears_bytes_in_flight() {
    let mut c = make_conn();
    c.bytes_in_flight = 4800;
    c.on_timeout();
    assert_eq!(c.bytes_in_flight, 0, "on_timeout() must zero bytes_in_flight");
}

// ---- Priority 3: Key Update ------------------------------------------

#[test]
fn key_phase_starts_false() {
    let c = make_conn();
    assert!(!c.key_phase, "initial key_phase must be false (RFC 9001 sec. 5.4)");
}

#[test]
fn key_update_toggles_phase_with_installed_secret() {
    let mut c = make_conn();
    install_write_secret(&mut c);
    assert!(!c.key_phase);
    c.key_update().expect("transport-owned key update");
    assert!(c.key_phase, "key_update() must flip key_phase to true when write secret is present");
}

#[test]
fn key_update_twice_restores_phase() {
    let mut c = make_conn();
    install_write_secret(&mut c);
    c.key_update().expect("first transport-owned key update");
    assert!(c.key_phase, "after first update: key_phase = true");
    // The second update derives from the rotated secret - re-install a known secret
    // so the derivation chain can continue without panicking.
    install_write_secret(&mut c);
    c.key_update().expect("second transport-owned key update");
    assert!(!c.key_phase, "after second update: key_phase must return to false");
}

#[test]
fn key_update_preserves_packet_number_for_the_new_traffic_secret() {
    let mut c = make_conn();
    c.next_send_pn_by_space[2] = 1234;
    install_write_secret(&mut c);

    c.key_update().expect("transport-owned key update");

    assert_eq!(c.next_send_pn_by_space[2], 1234);
}

#[test]
fn key_update_does_not_fallback_when_provider_rejects() {
    let mut c = make_conn();
    c.enable_tls("chrome").expect("test rustls provider");
    install_write_secret(&mut c);
    let (secret_before, generation_before) = {
        let crypto = c.crypto.read();
        (
            crypto.write_secret_1rtt.as_ref().map(|secret| secret.as_slice().to_vec()),
            crypto.write_generation_1rtt,
        )
    };

    let error = c.key_update().expect_err("incomplete provider must reject key update");

    assert!(matches!(error, ConnectionError::TlsError(_)));
    assert!(!c.key_phase, "provider failure must not toggle the key phase");
    let crypto = c.crypto.read();
    assert_eq!(
        crypto.write_secret_1rtt.as_ref().map(|secret| secret.as_slice().to_vec()),
        secret_before,
        "provider failure must not rotate the transport write secret"
    );
    assert_eq!(
        crypto.write_generation_1rtt, generation_before,
        "provider failure must not rotate the transport write generation"
    );
    assert_eq!(c.local_error, Some(error));
}

#[test]
fn tls_crypto_failure_queues_connection_close() {
    let mut c = make_conn();
    c.enable_tls("chrome").expect("test rustls provider");

    let result = c.process_crypto_frame(
        qf_transport_types::QuicEncryptionLevel::Initial,
        0,
        std::borrow::Cow::Owned(vec![0xff; 64]),
    );

    assert!(matches!(result, Err(ConnectionError::TlsError(_))));
    assert!(c.is_closed(), "TLS failure must close the connection");
    assert!(matches!(c.local_error(), Some(ConnectionError::TlsError(_))));
    assert!(c.pending_control.iter().any(|frame| matches!(
        frame,
        Frame::ConnectionClose { error_code, .. } if (0x0100..=0x01ff).contains(error_code)
    )));
}

#[test]
fn inbound_crypto_capacity_failure_queues_rfc_close_at_every_level() {
    for provider_enabled in [false, true] {
        for level in [
            qf_transport_types::QuicEncryptionLevel::Initial,
            qf_transport_types::QuicEncryptionLevel::Handshake,
            qf_transport_types::QuicEncryptionLevel::Application,
        ] {
            let mut connection = make_conn();
            if provider_enabled {
                connection.enable_tls("crypto-capacity-test").expect("enable real TLS provider");
            }
            let result =
                connection.process_crypto_frame(level, 65_536, std::borrow::Cow::Owned(vec![0xA5]));
            assert_eq!(result, Err(ConnectionError::CryptoBufferExceeded));
            assert!(connection.is_closed(), "capacity rejection must close at {level:?}");
            assert_eq!(connection.local_error(), Some(&ConnectionError::CryptoBufferExceeded));
            assert!(matches!(
                connection.pending_control.front(),
                Some(Frame::ConnectionClose { error_code: 0x0d, .. })
            ));
            assert_eq!(connection.pending_control.len(), 1);
            assert_eq!(
                connection.process_crypto_frame(
                    level,
                    u64::MAX,
                    std::borrow::Cow::Owned(vec![0x5A]),
                ),
                Err(ConnectionError::InvalidPacket)
            );
            assert_eq!(connection.local_error(), Some(&ConnectionError::CryptoBufferExceeded));
            assert_eq!(connection.pending_control.len(), 1);
        }
    }
}

#[test]
fn conflicting_inbound_crypto_bytes_queue_protocol_close() {
    for provider_enabled in [false, true] {
        let mut connection = make_conn();
        if provider_enabled {
            connection.enable_tls("crypto-overlap-test").expect("enable real TLS provider");
        }
        connection
            .process_crypto_frame(
                qf_transport_types::QuicEncryptionLevel::Initial,
                1,
                std::borrow::Cow::Owned(b"bc".to_vec()),
            )
            .expect("hold reordered CRYPTO bytes");
        let result = connection.process_crypto_frame(
            qf_transport_types::QuicEncryptionLevel::Initial,
            2,
            std::borrow::Cow::Owned(b"XY".to_vec()),
        );
        assert_eq!(result, Err(ConnectionError::InvalidFrame));
        assert!(connection.is_closed());
        assert_eq!(connection.local_error(), Some(&ConnectionError::InvalidFrame));
        assert!(matches!(
            connection.pending_control.front(),
            Some(Frame::ConnectionClose { error_code: 0x0a, .. })
        ));
        assert_eq!(connection.pending_control.len(), 1);
    }
}

#[test]
fn invalid_inbound_crypto_range_queues_frame_encoding_close() {
    let mut connection = make_conn();
    let result = connection.process_crypto_frame(
        qf_transport_types::QuicEncryptionLevel::Initial,
        u64::MAX,
        std::borrow::Cow::Owned(vec![0xA5]),
    );
    assert_eq!(result, Err(ConnectionError::InvalidPacket));
    assert!(connection.is_closed());
    assert_eq!(connection.local_error(), Some(&ConnectionError::InvalidPacket));
    assert!(matches!(
        connection.pending_control.front(),
        Some(Frame::ConnectionClose { error_code: 0x07, .. })
    ));
}

#[test]
fn crypto_capacity_close_is_protected_and_peer_opened() {
    let mut pair = bench_paired_1rtt_connections();
    let result = pair.client.process_crypto_frame(
        qf_transport_types::QuicEncryptionLevel::Application,
        65_536,
        std::borrow::Cow::Owned(vec![0xA5]),
    );
    assert_eq!(result, Err(ConnectionError::CryptoBufferExceeded));

    let mut packet = [0u8; 1500];
    let (length, _) = pair.client.send(&mut packet).expect("seal CRYPTO_BUFFER_EXCEEDED close");
    pair.server.recv(&mut packet[..length], &pair.recv_info).expect("peer opens protected close");
    assert!(matches!(
        pair.server.remote_error(),
        Some(ConnectionError::PeerConnectionClosed { error_code: 0x0d, .. })
    ));
}

// ---- Priority 4: In-Flight / Congestion Control ----------------------

#[test]
fn can_send_allows_when_below_cwnd() {
    let c = make_conn();
    // Fresh connection: bytes_in_flight = 0, cwnd = INITIAL_WINDOW.
    assert!(c.can_send(100), "can_send(100) must be true on fresh connection");
}

#[test]
fn can_send_blocks_when_bytes_exceed_cwnd() {
    let mut c = make_conn();
    c.bytes_in_flight = c.cwnd + 1;
    assert!(!c.can_send(1), "can_send must return false when bytes_in_flight exceeds cwnd");
}

#[test]
fn bytes_in_flight_cleared_by_timeout_restores_can_send() {
    let mut c = make_conn();
    // Saturate the congestion window.
    c.bytes_in_flight = c.cwnd + 1;
    assert!(!c.can_send(1), "precondition: window saturated");
    c.on_timeout();
    assert_eq!(c.bytes_in_flight, 0, "on_timeout must clear bytes_in_flight");
    assert!(c.can_send(1), "can_send must be true after timeout clears in-flight");
}

// ---- Connection State Transitions ------------------------------------

#[test]
fn new_connection_starts_unestablished() {
    let c = make_conn();
    assert!(!c.is_established(), "fresh connection must not be established");
    assert!(!c.is_closed(), "fresh connection must not be closed");
    assert!(!c.is_draining, "fresh connection must not be draining");
}

#[test]
fn client_keeps_handshake_keys_after_half_rtt() {
    let mut connection = make_conn();
    connection
        .crypto
        .write()
        .install_aes_gcm_handshake(&[0x11u8; 32])
        .expect("install client handshake keys");
    connection.on_peer_one_rtt_packet();
    assert!(
        connection.crypto.read().seal_handshake.is_some(),
        "0.5-RTT must not drop the client's Handshake keys"
    );
    assert!(
        connection.crypto.read().seal_initial.is_none(),
        "Initial keys may be discarded once 1-RTT is in use"
    );
}

#[test]
fn client_discards_handshake_keys_after_handshake_ack() {
    let mut connection = make_conn();
    connection
        .crypto
        .write()
        .install_aes_gcm_handshake(&[0x22u8; 32])
        .expect("install client handshake keys");
    connection.confirm_client_handshake();
    assert!(
        connection.crypto.read().seal_handshake.is_none(),
        "a Handshake ACK confirms Finished and must drop Handshake keys"
    );
}

#[test]
fn server_keeps_handshake_keys_after_one_rtt() {
    let mut connection = Connection::new_with_role(
        b"test_scid_0123456789",
        local(),
        peer(),
        Config::new_with_version(PROTOCOL_VERSION).unwrap(),
        true,
    )
    .expect("valid test server connection");
    connection
        .crypto
        .write()
        .install_aes_gcm_handshake(&[0x33u8; 32])
        .expect("install server handshake keys");
    connection.on_peer_one_rtt_packet();
    assert!(
        connection.crypto.read().seal_handshake.is_some(),
        "server must keep Handshake keys so Finished can still be ACKed"
    );
}

#[test]
fn handshake_done_control_frames_coalesce() {
    let mut connection = make_conn();
    Connection::queue_control_frame(&mut connection.pending_control, Frame::HandshakeDone);
    Connection::queue_control_frame(&mut connection.pending_control, Frame::HandshakeDone);
    assert_eq!(
        connection
            .pending_control
            .iter()
            .filter(|frame| matches!(frame, Frame::HandshakeDone))
            .count(),
        1,
        "HANDSHAKE_DONE must be queued at most once"
    );
}

#[test]
fn post_handshake_envelope_waits_for_pending_handshake_flight() {
    let mut c = make_conn();
    c.test_only_transport_fixture = true;
    c.is_established = true;
    c.crypto.write().crypto_handshake.send(b"client-finished").expect("queue handshake flight");

    assert!(!c.post_handshake_datagram_ready().expect("readiness probe"));

    let (_, flight) = c
        .next_crypto_frame(qf_transport_types::QuicEncryptionLevel::Handshake, usize::MAX)
        .expect("next handshake frame")
        .expect("pending handshake flight");
    assert_eq!(flight, b"client-finished");
    assert!(c.post_handshake_datagram_ready().expect("readiness probe"));
}

#[test]
fn server_role_sets_is_server_flag() {
    let s = Connection::new_with_role(
        b"server_cid_12345678",
        local(),
        peer(),
        Config::new_with_version(PROTOCOL_VERSION).unwrap(),
        true,
    )
    .expect("valid test connection configuration");
    assert!(s.is_server(), "server connection must report is_server=true");
}

#[test]
fn close_transport_queues_connection_close_frame() {
    let mut c = make_conn();
    c.close(false, 0x0a, b"flow_control").unwrap();
    let has_conn_close = c
        .pending_control
        .iter()
        .any(|f| matches!(f, Frame::ConnectionClose { error_code: 0x0a, .. }));
    assert!(has_conn_close, "close(app=false) must queue ConnectionClose frame");
}

#[test]
fn double_close_is_idempotent() {
    let mut pair = bench_paired_1rtt_connections();
    pair.client.close(false, 1, b"first").unwrap();
    pair.client.close(true, 2, b"second").unwrap();

    assert!(pair.client.is_closed(), "connection must remain closed after double close");
    assert!(pair.client.is_draining(), "connection must remain draining after double close");
    assert_eq!(pair.client.pending_control.len(), 1, "exactly one close frame must be queued");
    assert!(matches!(
        pair.client.pending_control.front(),
        Some(Frame::ConnectionClose { error_code: 1, reason, .. })
            if reason.as_ref() == b"first"
    ));

    let mut packet = [0u8; 1500];
    let (packet_len, _) = pair.client.send(&mut packet).expect("first close must serialize");
    assert!(pair.client.pending_control.is_empty(), "close frame must be removed after send");
    pair.server.recv(&mut packet[..packet_len], &pair.recv_info).expect("close must decrypt");
    assert_eq!(
        pair.server.remote_error(),
        Some(&ConnectionError::PeerConnectionClosed {
            error_code: 1,
            frame_type: 0,
            reason: b"first".to_vec(),
        })
    );
    assert!(matches!(pair.client.send(&mut packet), Err(ConnectionError::Done)));
}

// ---- Stream Open/Close and Flow Control ------------------------------

#[test]
fn stream_send_creates_stream_entry() {
    let mut c = make_conn();
    c.peer_max_data = 10_000;
    c.stream_send(4, b"hello", false).unwrap();
    assert!(c.streams.contains_key(&4), "stream_send must create stream entry");
}

#[test]
fn stream_send_with_fin_marks_send_fin() {
    let mut c = make_conn();
    c.peer_max_data = 10_000;
    c.stream_send(4, b"done", true).unwrap();
    let s = c.streams.get(&4).expect("stream must exist");
    assert!(s.send_fin, "stream must have send_fin set after fin=true");
}

#[test]
fn stream_send_after_fin_returns_final_size_error() {
    let mut c = make_conn();
    c.peer_max_data = 10_000;
    c.stream_send(4, b"done", true).unwrap();
    let err = c.stream_send(4, b"more", false).unwrap_err();
    assert!(
        matches!(err, crate::error::ConnectionError::FinalSize),
        "sending after FIN must return FinalSize error, got {:?}",
        err
    );
}

#[test]
fn stream_writable_list_tracks_active_streams() {
    let mut c = make_conn();
    c.peer_max_data = 10_000;
    c.stream_send(0, b"a", false).unwrap();
    c.stream_send(4, b"b", false).unwrap();
    assert!(c.writable_streams.contains(&0), "stream 0 must be writable");
    assert!(c.writable_streams.contains(&4), "stream 4 must be writable");
    assert!(c.writable_stream_ids.contains(&0));
    assert!(c.writable_stream_ids.contains(&4));
}

#[test]
fn stream_membership_sets_follow_queue_pop_lifecycle() {
    let mut c = make_conn();
    c.peer_max_data = 10_000;
    c.stream_send(0, b"a", false).unwrap();
    assert_eq!(c.stream_writable_next(), Some(0));
    assert!(!c.writable_stream_ids.contains(&0));

    assert!(c.readable_stream_ids.insert(4));
    c.readable_streams.push_back(4);
    assert!(!c.readable_stream_ids.insert(4), "readable membership must deduplicate");
    assert_eq!(c.stream_readable_next(), Some(4));
    assert!(!c.readable_stream_ids.contains(&4));

    assert_eq!(c.enqueue_peer_stream_reset(8, 42, 0), Ok(()));
    assert_eq!(c.enqueue_peer_stream_reset(8, 99, 0), Ok(()));
    assert_eq!(c.stream_reset_next(), Some((8, 42)));
    assert!(!c.reset_stream_ids.contains(&8));
}

#[test]
fn peer_stream_reset_notifications_are_bounded_before_publication() {
    let mut c = make_conn();
    for stream_id in 0..MAX_PENDING_STREAM_RESETS as u64 {
        assert_eq!(c.enqueue_peer_stream_reset(stream_id, 7, 0), Ok(()));
    }
    assert_eq!(
        c.enqueue_peer_stream_reset(MAX_PENDING_STREAM_RESETS as u64, 7, 0),
        Err(crate::error::ConnectionError::ProtocolViolation)
    );
    assert!(!c.reset_stream_ids.contains(&(MAX_PENDING_STREAM_RESETS as u64)));
}

// ---- Error Handling: Transport Errors, Reset -------------------------

#[test]
fn local_error_none_on_fresh_connection() {
    let c = make_conn();
    assert!(c.local_error.is_none(), "fresh connection must not have local_error");
    assert!(c.remote_error.is_none(), "fresh connection must not have remote_error");
    assert!(c.error().is_none(), "fresh connection must not expose an error");
}

#[test]
fn close_sets_structured_local_application_error() {
    let mut c = make_conn();
    c.close(true, 7, b"bye").unwrap();
    assert!(
        matches!(
            c.local_error,
            Some(crate::error::ConnectionError::LocalApplicationClosed {
                error_code: 7,
                reason,
            }) if reason == b"bye"
        ),
        "application close must preserve its structured local error"
    );
}

#[test]
fn close_sets_structured_local_transport_error() {
    let mut c = make_conn();
    c.close(false, 9, b"transport bye").unwrap();
    assert_eq!(
        c.local_error(),
        Some(&crate::error::ConnectionError::LocalConnectionClosed {
            error_code: 9,
            frame_type: 0,
            reason: b"transport bye".to_vec(),
        })
    );
}

#[test]
fn close_preserves_earlier_tls_root_cause() {
    let mut c = make_conn();
    let root = ConnectionError::TlsError("provider failure".to_string());
    c.record_local_error(root.clone());
    c.close(false, 0x100, b"tls shutdown").unwrap();
    assert_eq!(c.local_error(), Some(&root));
    assert_eq!(c.error(), Some(&root));
}

#[test]
fn timeout_increments_lost_stats() {
    let mut c = make_conn();
    c.peer_max_data = 10_000;
    // Queue some data to trigger the lost counter in on_timeout
    c.stream_send(0, b"some data for timeout test", false).unwrap();
    let lost_before = c.stats.lost;
    c.on_timeout();
    assert!(
        c.stats.lost > lost_before,
        "on_timeout must increment lost stats when streams have pending data"
    );
}

// ---- 0-RTT Early Data Paths ------------------------------------------

#[test]
fn is_in_early_data_requires_active_directional_keys() {
    use crate::crypto::aead::{Algorithm, KeyScheduleHooks, Level};

    let mut cfg = Config::new_with_version(PROTOCOL_VERSION).unwrap();
    cfg.enable_early_data = true;
    let mut connection =
        Connection::new_with_role(b"test_scid_0123456789", local(), peer(), cfg, false)
            .expect("valid test connection configuration");
    connection.enable_tls("zero-rtt-active-test").expect("enable TLS provider");
    assert!(!connection.is_in_early_data(), "a config flag without a ticket is inactive");
    {
        let mut crypto = connection.crypto.write();
        crypto.set_zero_rtt_enabled(true);
        crypto
            .set_write_secret(Level::ZeroRTT, Algorithm::AES128_GCM, &[0x31; 32])
            .expect("install client early sealer");
    }
    assert!(connection.is_in_early_data(), "installed client keys activate early data");
}

#[test]
fn not_in_early_data_when_established() {
    let mut cfg = Config::new_with_version(PROTOCOL_VERSION).unwrap();
    cfg.enable_early_data = true;
    let mut c = Connection::new_with_role(b"test_scid_0123456789", local(), peer(), cfg, false)
        .expect("valid test connection configuration");
    c.is_established = true;
    assert!(!c.is_in_early_data(), "established connection must not be in early data");
}

#[test]
fn not_in_early_data_when_disabled() {
    let c = make_conn();
    assert!(
        !c.is_in_early_data(),
        "connection without enable_early_data must not be in early data"
    );
}

// ---- Idle Timeout and Keepalive --------------------------------------

#[test]
fn timeout_returns_some_duration() {
    let c = make_conn();
    let t = c.timeout();
    assert!(t.is_some(), "timeout() must return Some");
    assert!(t.unwrap() > Duration::from_secs(0), "timeout must be positive");
}

#[test]
fn timeout_uses_configured_max_idle_timeout() {
    let mut config = Config::new_with_version(PROTOCOL_VERSION).unwrap();
    config.set_max_idle_timeout(1_234);
    let c = Connection::new_with_role(b"test_scid_0123456789", local(), peer(), config, false)
        .expect("valid test connection configuration");

    assert_eq!(c.timeout(), Some(Duration::from_millis(1_234)));
}

#[test]
fn zero_max_idle_timeout_disables_idle_expiry() {
    let mut config = Config::new_with_version(PROTOCOL_VERSION).unwrap();
    config.set_max_idle_timeout(0);
    let mut c = Connection::new_with_role(b"test_scid_0123456789", local(), peer(), config, false)
        .expect("valid test connection configuration");
    c.last_activity = Instant::now() - Duration::from_secs(60);

    assert_eq!(c.timeout(), None);
    assert!(!c.idle_timeout_elapsed());
}

#[test]
fn on_timeout_does_not_inflate_rtt() {
    // RFC 9000 sec. 5.1: RTT estimate is only updated from ACK samples,
    // not from timeout events. The previous code added 100ms on every
    // timeout, causing monotonic RTT inflation (0->385ms on loopback).
    // This test verifies the fix: on_timeout must NOT change self.rtt.
    let mut c = make_conn();
    let rtt_before = c.rtt;
    c.on_timeout();
    assert_eq!(
        c.rtt, rtt_before,
        "on_timeout must NOT inflate RTT - only ACK samples update RTT (RFC 9000 sec. 5.1)"
    );
}

#[test]
fn multiple_timeouts_accumulate() {
    let mut c = make_conn();
    c.on_timeout();
    c.on_timeout();
    assert!(c.timeout_count >= 2, "multiple on_timeout calls must accumulate timeout_count");
}

fn live_tls_client_server(
    version: u32,
    label: &str,
) -> (Connection, Connection, RecvInfo, RecvInfo) {
    let client_addr = "127.0.0.1:29101".parse().unwrap();
    let server_addr = "127.0.0.1:29102".parse().unwrap();
    let mut client_config = Config::new_with_version(version).unwrap();
    client_config.verify_peer = false;
    let mut server_config = Config::new_with_version(version).unwrap();
    server_config.verify_peer = false;
    let mut client =
        Connection::new_client(b"len-client-scid", client_addr, server_addr, client_config)
            .unwrap();
    let server_scid = b"len-server-scid";
    client.set_initial_dcid(ConnectionId::from_ref(server_scid));
    let mut server = packet::accept(
        server_scid,
        Some(server_scid),
        server_addr,
        client_addr,
        &mut server_config,
    )
    .unwrap();
    server.set_destination_cid(client.scid);
    let environment = std::sync::Arc::new(crate::env_utils::EnvSnapshot::default());
    client.set_environment_snapshot(std::sync::Arc::clone(&environment));
    server.set_environment_snapshot(environment);
    client.enable_tls(label).unwrap();
    server.enable_tls(label).unwrap();
    let mut profile = crate::qftls::TlsProfile::chrome_130();
    profile.timing_jitter = None;
    profile.sni = Some("localhost".to_string());
    client.configure_tls(&profile, "localhost").unwrap();
    server.configure_tls(&profile, "localhost").unwrap();
    let client_to_server = RecvInfo { from: client_addr, to: server_addr, ecn: None };
    let server_to_client = RecvInfo { from: server_addr, to: client_addr, ecn: None };
    (client, server, client_to_server, server_to_client)
}

#[test]
fn sent_flights_carry_minimal_rfc_length_field() {
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        let (mut client, mut server, c2s, s2c) = live_tls_client_server(version, "rfc-length-send");
        let mut packet = [0u8; 4096];
        // The key share of a browser fills more than one packet.
        let mut client_packets = 0;
        while let Ok((client_len, _)) = client.send(&mut packet) {
            client_packets += 1;
            let (client_hdr, client_pn_off) =
                packet::parse_header(&packet[..client_len], 0).unwrap();
            assert_eq!(client_hdr.ty, PacketType::Initial);
            let declared = client_hdr.length.expect("Initial carries Length") as usize;
            assert_eq!(client_pn_off + declared, client_len);
            let varint_width = qf_transport_pn::varint::varint_len(client_hdr.length.unwrap());
            let (decoded, used) = crate::transport::varint::read_varint(
                &packet[client_pn_off - varint_width..client_pn_off],
            )
            .unwrap();
            assert_eq!(decoded as usize, declared);
            assert_eq!(used, varint_width);
            server.recv(&mut packet[..client_len], &c2s).unwrap();
        }
        assert_eq!(client_packets, 2);

        let (server_len, _) = server.send(&mut packet).unwrap();
        let (server_hdr, server_pn_off) = packet::parse_header(&packet[..server_len], 0).unwrap();
        assert_eq!(server_hdr.ty, PacketType::Initial);
        assert_eq!(
            server_pn_off + server_hdr.length.expect("server Initial Length") as usize,
            server_len
        );
        client.recv(&mut packet[..server_len], &s2c).unwrap();

        // Whatever the server emits next - a further Initial or the first
        // Handshake packet - must carry the same RFC Length contract.
        let (next_len, _) = server.send(&mut packet).expect("second server flight");
        let (next_hdr, next_pn_off) = packet::parse_header(&packet[..next_len], 0).unwrap();
        assert!(matches!(next_hdr.ty, PacketType::Initial | PacketType::Handshake));
        assert_eq!(next_pn_off + next_hdr.length.unwrap() as usize, next_len);
    }
}

#[test]
fn coalesced_datagram_processes_each_declared_packet() {
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        let (mut client, mut server, c2s, s2c) = live_tls_client_server(version, "rfc-coalesce");
        let mut packet = [0u8; 4096];
        while let Ok((client_len, _)) = client.send(&mut packet) {
            server.recv(&mut packet[..client_len], &c2s).unwrap();
        }
        let (first_len, _) = server.send(&mut packet).unwrap();
        let first_flight = packet[..first_len].to_vec();
        let (second_len, _) = server.send(&mut packet).expect("second server flight");
        let mut datagram = first_flight;
        datagram.extend_from_slice(&packet[..second_len]);
        let recv_before = client.stats.recv;
        assert_eq!(client.recv(&mut datagram, &s2c), Ok(datagram.len()));
        assert_eq!(client.stats.recv, recv_before + 2);
    }
}

#[test]
fn trailing_bytes_after_declared_span_are_dropped() {
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        let (mut client, mut server, c2s, _s2c) = live_tls_client_server(version, "rfc-trailing");
        let mut packet = [0u8; 4096];
        let (client_len, _) = client.send(&mut packet).unwrap();
        let mut datagram = packet[..client_len].to_vec();
        datagram.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef]);
        let recv_before = server.stats.recv;
        // The garbage trailer is a packet of its own. It must neither be absorbed
        // into the declared Initial span nor stop the Initial.
        assert_eq!(server.recv(&mut datagram, &c2s), Ok(datagram.len()));
        assert_eq!(server.stats.recv, recv_before + 1);
    }
}

fn dump_dgram_parse(lines: &mut Vec<String>, idx: usize, dir: &str, dgram: &[u8]) {
    lines.push(format!("DGRAM {idx} {dir} len={}", dgram.len()));
    let mut off = 0usize;
    let mut k = 0usize;
    while off < dgram.len() {
        let rest = &dgram[off..];
        match packet::parse_header(rest, 0) {
            Ok((hdr, pn_off)) => {
                let span = packet::packet_wire_span(rest, 0);
                let (ver, tok) = match hdr.ty {
                    PacketType::Initial => (
                        format!("0x{:08x}", hdr.version),
                        hdr.token.as_deref().map_or(0, |t| t.len()).to_string(),
                    ),
                    PacketType::Handshake | PacketType::ZeroRTT | PacketType::Retry => {
                        (format!("0x{:08x}", hdr.version), "-".to_string())
                    }
                    PacketType::Short => ("-".to_string(), "-".to_string()),
                    _ => (format!("0x{:08x}", hdr.version), "-".to_string()),
                };
                let len_field = hdr.length.map_or("-".to_string(), |v| v.to_string());
                let end = off + span;
                let ty = hdr.ty;
                lines.push(format!(
                    "PKT {k} off={off} ver={ver} ty={ty:?} pn_off={pn_off} len={len_field} tok={tok} span={end}"
                ));
                off += span;
            }
            Err(_) => {
                lines.push(format!("PKT {k} off={off} ty=error span={}", dgram.len()));
                break;
            }
        }
        k += 1;
    }
}

/// Writes the recorded wire datagrams as a LINKTYPE_RAW pcap: each payload is
/// wrapped in a synthesized IPv4/UDP envelope so an independent dissector
/// (tshark) can decode the QUIC packets. The QUIC bytes are exactly what was
/// passed to `send_to` on the real sockets.
fn write_dgram_pcap(
    path: &str,
    records: &[(std::net::SocketAddr, std::net::SocketAddr, Vec<u8>)],
) -> std::io::Result<()> {
    let mut pcap = Vec::new();
    // Global header, little-endian (magic d4 c3 b2 a1), LINKTYPE_RAW = 101.
    pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    pcap.extend_from_slice(&2u16.to_le_bytes());
    pcap.extend_from_slice(&4u16.to_le_bytes());
    pcap.extend_from_slice(&0i32.to_le_bytes());
    pcap.extend_from_slice(&0u32.to_le_bytes());
    pcap.extend_from_slice(&65535u32.to_le_bytes());
    pcap.extend_from_slice(&101u32.to_le_bytes());
    let mut usec = 0u32;
    for (src, dst, payload) in records {
        let (std::net::SocketAddr::V4(src4), std::net::SocketAddr::V4(dst4)) = (src, dst) else {
            continue;
        };
        let frame_len = 20 + 8 + payload.len();
        if frame_len > u16::MAX as usize {
            continue;
        }
        usec += 100;
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&usec.to_le_bytes());
        pcap.extend_from_slice(&(frame_len as u32).to_le_bytes());
        pcap.extend_from_slice(&(frame_len as u32).to_le_bytes());
        // IPv4 header (no options): version 4, IHL 5, protocol 17.
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(frame_len as u16).to_be_bytes());
        ip[6] = 0x40; // DF
        ip[8] = 64; // TTL
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&src4.ip().octets());
        ip[16..20].copy_from_slice(&dst4.ip().octets());
        let (words, _) = ip.as_chunks::<2>();
        let mut sum = words.iter().fold(0u32, |acc, w| acc + u16::from_be_bytes(*w) as u32);
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        pcap.extend_from_slice(&ip);
        // UDP header; checksum 0 = "no checksum" (legal for IPv4).
        pcap.extend_from_slice(&src4.port().to_be_bytes());
        pcap.extend_from_slice(&dst4.port().to_be_bytes());
        pcap.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pcap.extend_from_slice(&0u16.to_be_bytes());
        pcap.extend_from_slice(payload);
    }
    std::fs::write(path, pcap)
}

#[allow(clippy::too_many_arguments)]
fn udp_pump_direction(
    src: &mut Connection,
    src_sock: &std::net::UdpSocket,
    dst: &mut Connection,
    dst_sock: &std::net::UdpSocket,
    dst_addr: std::net::SocketAddr,
    dir: &str,
    dump: &mut Vec<String>,
    dgram_idx: &mut usize,
    recorded: &mut Vec<(std::net::SocketAddr, std::net::SocketAddr, Vec<u8>)>,
) {
    let mut out = [0u8; 4096];
    let mut staging: Vec<u8> = Vec::new();
    // Always drain the destination socket: datagrams already queued there
    // must reach `dst` even when `src` has nothing left to send this turn.
    let mut drain_dst = |dump: &mut Vec<String>, dgram_idx: &mut usize| loop {
        let mut d = [0u8; 4096];
        match dst_sock.recv_from(&mut d) {
            Ok((len, from)) => {
                dump_dgram_parse(dump, *dgram_idx, dir, &d[..len]);
                *dgram_idx += 1;
                let info = RecvInfo { from, to: dst_addr, ecn: None };
                match dst.recv(&mut d[..len], &info) {
                    Ok(_) | Err(ConnectionError::Done) => {}
                    Err(error) => panic!("{dir} recv failed: {error:?}"),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("udp recv_from failed: {error}"),
        }
    };
    // Coalesce consecutive long-header packets into one datagram exactly as
    // RFC 9000 section 12.2 permits; a Short packet always ends a datagram.
    let src_addr = src_sock.local_addr().expect("src local addr");
    let mut emit = |bytes: &[u8]| {
        src_sock.send_to(bytes, dst_addr).expect("udp send_to");
        recorded.push((src_addr, dst_addr, bytes.to_vec()));
    };
    loop {
        match src.send(&mut out) {
            Ok((n, _)) if n > 0 => {
                let long = out[0] & packet::FORM_BIT != 0;
                if long && staging.len() + n <= 2048 {
                    staging.extend_from_slice(&out[..n]);
                    continue;
                }
                if !staging.is_empty() {
                    emit(&staging);
                    staging.clear();
                }
                emit(&out[..n]);
            }
            Ok(_) => break,
            Err(ConnectionError::Done) => break,
            Err(error) => panic!("{dir} send failed: {error:?}"),
        }
    }
    if !staging.is_empty() {
        emit(&staging);
    }
    drain_dst(dump, dgram_idx);
}

/// Drives real UDP-socket handshakes for v1 and v2, records the local
/// parser's view of every received datagram, and - when QF_FLIGHT_DUMP /
/// QF_DGRAM_PCAP are set - writes the dump plus a raw-IP pcap of the exact
/// wire bytes for the independent-capture comparison gate.
#[test]
fn live_udp_first_flights_carry_rfc_length_and_coalesce() {
    let mut dump: Vec<String> = Vec::new();
    let mut dgram_idx = 0usize;
    let mut recorded: Vec<(std::net::SocketAddr, std::net::SocketAddr, Vec<u8>)> = Vec::new();
    // QF_UDP_VERSION=1|2 restricts the run to one version so capture artifacts
    // (keylog, pcap, private dump) stay single-session for the wire-proof tool.
    let only_version = std::env::var("QF_UDP_VERSION")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .map(|v| if v == 2 { crate::transport::PROTOCOL_VERSION_V2 } else { PROTOCOL_VERSION });
    for version in [PROTOCOL_VERSION, crate::transport::PROTOCOL_VERSION_V2] {
        if let Some(only) = only_version {
            if version != only {
                continue;
            }
        }
        let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
        let server_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind server");
        client_sock.set_nonblocking(true).expect("nonblocking");
        server_sock.set_nonblocking(true).expect("nonblocking");
        let client_addr = client_sock.local_addr().expect("client addr");
        let server_addr = server_sock.local_addr().expect("server addr");
        dump.push(format!(
            "# version=0x{version:08x} client_port={} server_port={}",
            client_addr.port(),
            server_addr.port()
        ));

        let mut client_config = Config::new_with_version(version).unwrap();
        client_config.verify_peer = false;
        let mut server_config = Config::new_with_version(version).unwrap();
        server_config.verify_peer = false;
        let mut client =
            Connection::new_client(b"udp-client-scid", client_addr, server_addr, client_config)
                .unwrap();
        let server_scid = b"udp-server-scid";
        client.set_initial_dcid(ConnectionId::from_ref(server_scid));
        let mut server = packet::accept(
            server_scid,
            Some(server_scid),
            server_addr,
            client_addr,
            &mut server_config,
        )
        .unwrap();
        server.set_destination_cid(client.scid);
        let environment = std::sync::Arc::new(crate::env_utils::EnvSnapshot::default());
        client.set_environment_snapshot(std::sync::Arc::clone(&environment));
        server.set_environment_snapshot(environment);
        client.enable_tls("udp-flight").unwrap();
        server.enable_tls("udp-flight").unwrap();
        let mut profile = crate::qftls::TlsProfile::chrome_130();
        profile.timing_jitter = None;
        profile.sni = Some("localhost".to_string());
        client.configure_tls(&profile, "localhost").unwrap();
        server.configure_tls(&profile, "localhost").unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !(client.is_established() && server.is_established()) {
            if std::time::Instant::now() >= deadline {
                eprintln!(
                    "TIMEOUT client_est={} server_est={} client_sent={} client_recv={} server_sent={} server_recv={} hs_c={} hs_s={}",
                    client.is_established(),
                    server.is_established(),
                    client.stats.sent,
                    client.stats.recv,
                    server.stats.sent,
                    server.stats.recv,
                    client.tls_handshake_complete(),
                    server.tls_handshake_complete()
                );
                for line in &dump {
                    eprintln!("{line}");
                }
                panic!("UDP handshake timed out");
            }
            udp_pump_direction(
                &mut client,
                &client_sock,
                &mut server,
                &server_sock,
                server_addr,
                "c2s",
                &mut dump,
                &mut dgram_idx,
                &mut recorded,
            );
            udp_pump_direction(
                &mut server,
                &server_sock,
                &mut client,
                &client_sock,
                client_addr,
                "s2c",
                &mut dump,
                &mut dgram_idx,
                &mut recorded,
            );
            // NOTE: `on_timeout()` is the terminal idle-timeout path (closes +
            // drains the connection), not a timer poll - the pump never calls
            // it, matching `complete_live_version_handshake`.
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(client.tls_handshake_complete());
        assert!(server.tls_handshake_complete());
    }

    // Every captured long-header packet declared an in-span Length: re-walk
    // the dump and assert each Initial/Handshake/0-RTT entry carried one.
    for line in &dump {
        if line.starts_with("PKT ")
            && (line.contains("ty=Initial")
                || line.contains("ty=Handshake")
                || line.contains("ty=ZeroRTT"))
        {
            assert!(!line.contains("len=-"), "long-header packet without declared Length: {line}");
        }
    }

    if let Ok(path) = std::env::var("QF_FLIGHT_DUMP") {
        std::fs::write(&path, dump.join("\n") + "\n").expect("write flight dump");
        eprintln!("wrote flight dump to {path} ({} lines)", dump.len());
    }
    if let Ok(path) = std::env::var("QF_DGRAM_PCAP") {
        write_dgram_pcap(&path, &recorded).expect("write datagram pcap");
        eprintln!("wrote datagram pcap to {path} ({} datagrams)", recorded.len());
    }
}

// ---- Private AEAD owner lifecycle --------------------------------------

/// Installs matching authenticated private 1-RTT owners on both peers so every
/// subsequent packet on either direction is privately protected.
fn install_private_owner_on_pair(pair: &mut BenchConnectionPair) {
    let client_key = [0x61; qf_crypto::PrivateAeadFamily::KEY_LEN];
    let client_iv = [0x62; qf_crypto::PrivateAeadFamily::IV_LEN];
    let server_key = [0x63; qf_crypto::PrivateAeadFamily::KEY_LEN];
    let server_iv = [0x64; qf_crypto::PrivateAeadFamily::IV_LEN];
    pair.client
        .crypto
        .write()
        .install_authenticated_private_1rtt(
            qf_crypto::PrivateAeadFamily::Aegis128L,
            &client_key,
            &client_iv,
            &server_key,
            &server_iv,
            1,
            1,
        )
        .expect("client private owner");
    pair.server
        .crypto
        .write()
        .install_authenticated_private_1rtt(
            qf_crypto::PrivateAeadFamily::Aegis128L,
            &server_key,
            &server_iv,
            &client_key,
            &client_iv,
            1,
            1,
        )
        .expect("server private owner");
}

/// Removes the standard 1-RTT/0-RTT openers so the peer can only open a packet
/// through the private owner - a strict proof that traffic is truly private.
fn sabotage_standard_openers(conn: &mut Connection) {
    let mut crypto = conn.crypto.write();
    crypto.read_1rtt = None;
    crypto.open_0rtt = None;
}

#[test]
fn private_owner_survives_validated_path_migration() {
    // The migration path stacks recv -> observe_incoming_path ->
    // begin_path_validation on top of the already deep send/recv frames, which
    // overflows the default test thread stack. Run on a dedicated thread with
    // an explicit stack size (same pattern as the qkey integration test).
    let res = std::thread::Builder::new()
        .name("private_owner_migration".to_string())
        .stack_size(32 * 1024 * 1024)
        .spawn(private_owner_survives_validated_path_migration_impl)
        .expect("spawn migration test thread")
        .join();
    assert!(res.is_ok(), "migration test thread panicked");
}

fn private_owner_survives_validated_path_migration_impl() {
    let mut pair = bench_paired_1rtt_connections();
    install_private_owner_on_pair(&mut pair);
    let mut packet = [0u8; 1500];

    // Baseline: private uplink on the original path.
    pair.client.stream_send(0, b"before-rebind", false).expect("queue uplink");
    let (len, _) = pair.client.send(&mut packet).expect("seal private uplink");
    pair.server.recv(&mut packet[..len], &pair.recv_info).expect("open private uplink");

    // From here the peers can only open packets through the private owner:
    // any packet that were standard-protected must fail to open.
    sabotage_standard_openers(&mut pair.server);
    sabotage_standard_openers(&mut pair.client);

    // NAT rebind: the server sees the same connection from a new source
    // address. The private owner is bound to the negotiated material and
    // packet boundaries, not to the path - the packet must still open.
    let migrated_client: std::net::SocketAddr = "127.0.0.1:49555".parse().unwrap();
    let rebound_to_server = RecvInfo { from: migrated_client, to: pair.recv_info.to, ecn: None };
    pair.client.stream_send(0, b"after-rebind", false).expect("queue uplink");
    let (len, _) = pair.client.send(&mut packet).expect("seal private uplink on rebound path");
    pair.server
        .recv(&mut packet[..len], &rebound_to_server)
        .expect("private open must survive the peer path change");

    // Passive migration kicked off: the server challenges the new path.
    let (_, _, challenge_peer, _) =
        pair.server.pending_path_validation_for_test().expect("path validation pending");
    assert_eq!(challenge_peer, migrated_client);
    let (len, challenge_info) = pair.server.send(&mut packet).expect("emit PATH_CHALLENGE");
    assert_eq!(challenge_info.to, migrated_client);
    assert!(challenge_info.path_control);

    // The client receives the challenge on its own (unchanged) address and
    // answers; both packets travel under the private owner only.
    let challenge_from_server =
        RecvInfo { from: pair.recv_info.to, to: pair.recv_info.from, ecn: None };
    pair.client
        .recv(&mut packet[..len], &challenge_from_server)
        .expect("open private PATH_CHALLENGE");
    let (len, response_info) = pair.client.send(&mut packet).expect("emit PATH_RESPONSE");
    assert_eq!(response_info.to, pair.recv_info.to);
    pair.server.recv(&mut packet[..len], &rebound_to_server).expect("open private PATH_RESPONSE");

    // Migration committed: peer address switched, validation cleared.
    assert_eq!(pair.server.peer_addr, migrated_client);
    assert!(pair.server.pending_path_validation_for_test().is_none());

    // Both directions keep flowing privately on the migrated path.
    pair.client.stream_send(0, b"post-migration-up", false).expect("queue uplink");
    let (len, _) = pair.client.send(&mut packet).expect("seal uplink");
    pair.server.recv(&mut packet[..len], &rebound_to_server).expect("open post-migration uplink");
    pair.server.stream_send(0, b"post-migration-down", false).expect("queue downlink");
    let (len, down_info) = pair.server.send(&mut packet).expect("seal downlink");
    assert_eq!(down_info.to, migrated_client);
    pair.client
        .recv(&mut packet[..len], &challenge_from_server)
        .expect("open post-migration downlink");
}

#[test]
fn private_owner_protects_graceful_close() {
    let mut pair = bench_paired_1rtt_connections();
    install_private_owner_on_pair(&mut pair);
    let mut packet = [0u8; 1500];

    // One private uplink so the peer tracks an active stream, then sabotage:
    // the close frame may only arrive under the private owner.
    pair.client.stream_send(0, b"payload", false).expect("queue uplink");
    let (len, _) = pair.client.send(&mut packet).expect("seal uplink");
    pair.server.recv(&mut packet[..len], &pair.recv_info).expect("open uplink");
    sabotage_standard_openers(&mut pair.server);

    pair.client.close(true, 42, b"session done").expect("queue graceful close");
    let (len, _) = pair.client.send(&mut packet).expect("seal protected close");
    pair.server.recv(&mut packet[..len], &pair.recv_info).expect("open private close");
    assert!(matches!(
        pair.server.remote_error(),
        Some(ConnectionError::PeerApplicationClosed { error_code: 42, .. })
    ));
}

#[test]
fn private_owner_is_fresh_per_connection() {
    // A fresh connection pair carries no private material: the negotiated
    // owner state must never leak across reconnects - negotiation restarts.
    let pair = bench_paired_1rtt_connections();
    for conn in [&pair.client, &pair.server] {
        assert_eq!(
            conn.packet_protection_snapshot().one_rtt.packet_aead_owner,
            crate::qftls::PacketProtectionOwner::TransportStandard
        );
    }
}

mod flow_and_packet;
mod key_update;
mod recovery_and_scheduling;
mod reliable_reset;
mod stream_limits;
