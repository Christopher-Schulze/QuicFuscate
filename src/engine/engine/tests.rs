use super::*;
use crate::engine::FecMode;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex as StdMutex, MutexGuard as StdMutexGuard};

static ENGINE_TUN_TEST_LOCK: StdMutex<()> = StdMutex::new(());

fn engine_tun_test_guard() -> StdMutexGuard<'static, ()> {
    ENGINE_TUN_TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

fn engine_tun_test_config() -> EngineConfig {
    let mut config = EngineConfig::default();
    config.interface.tun_name.clear();
    // Engine tests may run with privileges and must never reroute their host.
    config.interface.split_tunnel = true;
    config
}

#[test]
fn canonical_circuit_example_parses_and_validates() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config/circuit-client.example.toml");
    let config = EngineConfig::from_file(&path).expect("parse canonical circuit example");
    config.validate().expect("validate canonical circuit example");
    assert_eq!(config.circuit.as_ref().expect("circuit").hops.len(), 3);
}

#[test]
fn advanced_required_private_policy_constructs_with_explicit_family() {
    let mut config = EngineConfig::default();
    config.stealth.mode = qf_engine_types::StealthMode::Manual;
    config.crypto.packet_protection_mode = qf_engine_types::PacketProtectionMode::AdvancedRequired;
    config.crypto.aead_preference = qf_engine_types::AeadPreference::Aegis128L;

    QuicFuscateEngine::new(config).expect(
        "explicit advanced-required opt-in with a private-capable stealth mode must construct",
    );
}

#[test]
fn advanced_required_private_policy_fails_closed_on_contradictions() {
    // Missing explicit family: validation must reject before any runtime exists.
    let mut missing_family = EngineConfig::default();
    missing_family.stealth.mode = qf_engine_types::StealthMode::Manual;
    missing_family.crypto.packet_protection_mode =
        qf_engine_types::PacketProtectionMode::AdvancedRequired;
    match QuicFuscateEngine::new(missing_family) {
        Ok(_) => panic!("advanced-required without a family must fail closed"),
        Err(EngineError::Config(message)) => {
            assert!(message.contains("advanced-required"), "error must name the mode: {message}");
        }
        Err(other) => panic!("missing-family returned the wrong error: {other:?}"),
    }

    // Standard-pinning stealth modes cannot host a required private upgrade.
    let mut stealth_conflict = EngineConfig::default();
    stealth_conflict.crypto.packet_protection_mode =
        qf_engine_types::PacketProtectionMode::AdvancedRequired;
    stealth_conflict.crypto.aead_preference = qf_engine_types::AeadPreference::Aegis128L;
    match QuicFuscateEngine::new(stealth_conflict) {
        Ok(_) => panic!("advanced-required inside a standard-pinned stealth mode must fail closed"),
        Err(EngineError::Config(message)) => {
            assert!(message.contains("stealth"), "error must name the stealth conflict: {message}");
        }
        Err(other) => panic!("stealth conflict returned the wrong error: {other:?}"),
    }

    // Multi-hop paths never propagate the policy onto hop connections.
    let mut circuit_conflict = EngineConfig::default();
    circuit_conflict.stealth.mode = qf_engine_types::StealthMode::Manual;
    circuit_conflict.crypto.packet_protection_mode =
        qf_engine_types::PacketProtectionMode::AdvancedRequired;
    circuit_conflict.crypto.aead_preference = qf_engine_types::AeadPreference::Aegis128L;
    circuit_conflict.connection.outer_hop = qf_engine_types::OuterHop::Masque;
    circuit_conflict.connection.qkey_token = Some(qf_engine_types::QKeyToken::new("ab".repeat(16)));
    circuit_conflict.connection.outer_hop_relay = Some(qf_engine_types::HopConfig {
        label: "edge".to_string(),
        endpoint: "relay.example.com:4433".to_string(),
        sni: "relay.example.com".to_string(),
        qkey_id: "0123456789ab".to_string(),
        qkey_token_ref: "env:QF_RELAY_QKEY".to_string(),
        role: qf_engine_types::HopRole::Relay,
        ..qf_engine_types::HopConfig::default()
    });
    match QuicFuscateEngine::new(circuit_conflict) {
        Ok(_) => panic!("advanced-required on a multi-hop path must fail closed"),
        Err(EngineError::Config(message)) => {
            assert!(message.contains("advanced-required"), "error must name the mode: {message}");
        }
        Err(other) => panic!("multi-hop conflict returned the wrong error: {other:?}"),
    }
}

#[test]
fn test_engine_lifecycle() {
    let _tun_guard = engine_tun_test_guard();
    if !crate::tun_available_for_engine_tests() {
        return;
    }
    let config = engine_tun_test_config();
    let mut engine = QuicFuscateEngine::new(config).unwrap();

    assert_eq!(engine.state(), EngineState::Created);

    engine.start().unwrap();
    assert_eq!(engine.state(), EngineState::Running);

    engine.stop().unwrap();
    assert_eq!(engine.state(), EngineState::Stopped);
}

#[test]
fn fec_policy_command_without_connection_reports_next_connection_scope() {
    let mut engine = QuicFuscateEngine::new(EngineConfig::default()).expect("engine");

    let result = engine.set_fec_mode(FecMode::Off).expect("policy command");

    assert_eq!(result.requested, FecMode::Off);
    assert_eq!(result.configured, FecMode::Off);
    assert_eq!(result.effective, None);
    assert_eq!(result.scope, FecPolicyCommandScope::NextConnection);
    assert_eq!(engine.fec_mode(), FecMode::Off);
    assert_eq!(engine.active_fec_mode(), None);
}

#[test]
fn structured_fec_command_returns_policy_acknowledgement() {
    let mut engine = QuicFuscateEngine::new(EngineConfig::default()).expect("engine");

    let result =
        engine.apply_command(EngineCommand::SetFecMode(FecMode::Off)).expect("policy command");

    let EngineCommandResult::FecPolicy(result) = result else {
        panic!("FEC command must return a typed policy acknowledgement");
    };
    assert_eq!(result.scope, FecPolicyCommandScope::NextConnection);
    assert_eq!(result.effective, None);
}

#[test]
fn next_connection_fec_command_updates_started_client_runtime_config() {
    let config = EngineConfig::default();
    let runtime = ClientRuntime::new(config.clone()).expect("client runtime");
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    engine.client_runtime = Some(runtime);
    engine.state = EngineState::Running;

    let result = engine.set_fec_mode(FecMode::Off).expect("policy command");

    assert_eq!(result.scope, FecPolicyCommandScope::NextConnection);
    assert_eq!(engine.client_runtime.as_ref().expect("runtime").next_fec_mode(), FecMode::Off);
}

#[test]
fn started_client_setters_update_the_next_connection_projection() {
    let config = EngineConfig::default();
    let runtime = ClientRuntime::new(config.clone()).expect("client runtime");
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    engine.client_runtime = Some(runtime);
    engine.state = EngineState::Running;

    engine.set_stealth_mode(crate::engine::StealthMode::StealthMax).expect("stealth update");
    engine.set_cc_algorithm(crate::engine::CcAlgorithm::Cubic).expect("congestion-control update");
    engine.set_traffic_padding(true).expect("padding update");
    engine.set_timing_obfuscation(true).expect("timing update");
    engine.set_0rtt(false).expect("0-RTT update");

    let next = engine.client_runtime.as_ref().expect("client runtime").next_config();
    assert_eq!(next.stealth.mode, crate::engine::StealthMode::StealthMax);
    assert_eq!(next.transport.cc_algorithm, crate::engine::CcAlgorithm::Cubic);
    assert_eq!(next.stealth.enable_traffic_padding, Some(true));
    assert_eq!(next.stealth.enable_timing_obfuscation, Some(true));
    assert!(!next.connection.enable_0rtt);
}

#[test]
fn started_client_rejects_startup_owned_config_changes() {
    let config = EngineConfig::default();
    let runtime = ClientRuntime::new(config.clone()).expect("client runtime");
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    engine.client_runtime = Some(runtime);
    engine.state = EngineState::Running;
    let before = toml::to_string(engine.config()).expect("serialize config");

    let error = engine
        .update_config(|candidate| candidate.interface.tun_mtu = 1400)
        .expect_err("started client must reject TUN replacement");

    assert!(matches!(error, EngineError::InvalidState(EngineState::Running, _)));
    assert_eq!(toml::to_string(engine.config()).expect("serialize config"), before);
    assert_eq!(
        toml::to_string(engine.client_runtime.as_ref().expect("client runtime").next_config())
            .expect("serialize next config"),
        before
    );
}

#[test]
fn started_client_rejects_fingerprint_rotation_policy_changes() {
    let config = EngineConfig::default();
    let runtime = ClientRuntime::new(config.clone()).expect("client runtime");
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    engine.client_runtime = Some(runtime);
    engine.state = EngineState::Running;
    let before = toml::to_string(engine.config()).expect("serialize config");

    let error = engine
        .update_config(|candidate| {
            candidate.fingerprint_rotation.enabled = Some(true);
            candidate.fingerprint_rotation.interval_secs = Some(60);
            candidate.fingerprint_rotation.mode = Some(crate::engine::RotationMode::Slots);
            candidate.fingerprint_rotation.profile_slots =
                Some(vec!["chrome@windows".to_string(), "firefox@windows".to_string()]);
        })
        .expect_err("started client must reject rotation policy replacement");

    match error {
        EngineError::InvalidState(EngineState::Running, message) => {
            assert!(message.contains("fingerprint rotation policy"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(toml::to_string(engine.config()).expect("serialize config"), before);
    assert_eq!(
        toml::to_string(engine.client_runtime.as_ref().expect("client runtime").next_config())
            .expect("serialize next config"),
        before
    );
}

#[test]
fn running_generic_server_rejects_control_plane_config_mutation() {
    let mut config = EngineConfig::default();
    config.engine.mode = EngineMode::Server;
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    engine.state = EngineState::Running;

    let error = engine
        .set_traffic_padding(true)
        .expect_err("running generic server must reject client-style mutation");

    assert!(matches!(error, EngineError::InvalidState(EngineState::Running, _)));
    assert_eq!(engine.config().stealth.enable_traffic_padding, None);
}

#[test]
fn circuit_entry_resolution_is_pinned_for_firewall_and_runtime_reuse() {
    let mut config = EngineConfig {
        circuit: Some(qf_engine_types::CircuitConfig {
            hops: vec![qf_engine_types::HopConfig {
                label: "Exit".to_string(),
                endpoint: "127.0.0.1:4433".to_string(),
                sni: "localhost".to_string(),
                qkey_id: "000000000001".to_string(),
                qkey_token_ref: "env:QKEY_EXIT".to_string(),
                ..qf_engine_types::HopConfig::default()
            }],
            ..qf_engine_types::CircuitConfig::default()
        }),
        ..EngineConfig::default()
    };
    let resolved = resolve_and_pin_client_entry(&mut config).expect("pin entry");
    assert_eq!(resolved, "127.0.0.1:4433".parse().expect("expected entry"));
    assert_eq!(resolve_client_entry(&config).expect("reuse pin"), resolved);
    assert_eq!(config.circuit.as_ref().expect("circuit").hops[0].pinned_endpoint, Some(resolved));
    assert!(!toml::to_string(&config).expect("serialize config").contains("pinned_endpoint"));
}

fn fallback_test_hop(
    endpoint: &str,
    qkey_id: &str,
    role: qf_engine_types::HopRole,
) -> qf_engine_types::HopConfig {
    qf_engine_types::HopConfig {
        label: endpoint.to_string(),
        endpoint: endpoint.to_string(),
        sni: "relay.example.com".to_string(),
        qkey_id: qkey_id.to_string(),
        qkey_token_ref: format!("env:QKEY_{qkey_id}"),
        role,
        ..qf_engine_types::HopConfig::default()
    }
}

#[test]
fn configured_standby_prefers_an_alternate_then_derives_explicit_exit_fallback() {
    let primary = qf_engine_types::CircuitConfig {
        hops: vec![
            fallback_test_hop(
                "entry.example.com:4433",
                "000000000001",
                qf_engine_types::HopRole::Relay,
            ),
            fallback_test_hop(
                "exit.example.com:4433",
                "000000000002",
                qf_engine_types::HopRole::Exit,
            ),
        ],
        allow_single_hop_fallback: true,
        ..qf_engine_types::CircuitConfig::default()
    };
    let mut config = EngineConfig { circuit: Some(primary), ..EngineConfig::default() };
    let fallback = configured_standby(&config).expect("derive standby").expect("fallback standby");
    assert!(is_configured_single_hop_fallback(&config, &fallback));
    assert_eq!(fallback.circuit.as_ref().expect("fallback circuit").hops.len(), 1);
    assert_eq!(
        fallback.circuit.as_ref().expect("fallback circuit").hops[0].endpoint,
        "exit.example.com:4433"
    );

    let alternate = qf_engine_types::CircuitConfig {
        hops: vec![fallback_test_hop(
            "alternate.example.com:4433",
            "000000000003",
            qf_engine_types::HopRole::Exit,
        )],
        ..qf_engine_types::CircuitConfig::default()
    };
    config.alternate_circuit = Some(alternate.clone());
    let standby =
        configured_standby(&config).expect("derive alternate").expect("alternate standby");
    assert!(!is_configured_single_hop_fallback(&config, &standby));
    assert!(standby
        .circuit
        .as_ref()
        .expect("alternate circuit")
        .has_same_operator_configuration(&alternate));
    assert!(standby.alternate_circuit.is_some());
}

#[test]
fn file_reload_replaces_created_config_and_rejects_invalid_candidate() {
    let root = std::env::temp_dir()
        .join(format!("quicfuscate-engine-reload-{}-file-reload", std::process::id()));
    let valid_path = root.with_extension("valid.toml");
    let invalid_path = root.with_extension("invalid.toml");

    let mut replacement = EngineConfig::default();
    replacement.connection.remote = "127.0.0.1:9443".to_string();
    replacement.stealth.enable_traffic_padding = Some(true);
    std::fs::write(&valid_path, toml::to_string(&replacement).expect("serialize valid config"))
        .expect("write valid config");

    let mut engine = QuicFuscateEngine::new(EngineConfig::default()).expect("engine");
    engine.reload_config_from_file(&valid_path).expect("valid reload");
    assert_eq!(engine.config().connection.remote, "127.0.0.1:9443");
    assert_eq!(engine.config().stealth.enable_traffic_padding, Some(true));

    let before_invalid = toml::to_string(engine.config()).expect("serialize current config");
    std::fs::write(&invalid_path, "[transport]\nmtu = 100\n").expect("write invalid config");
    assert!(engine.reload_config_from_file(&invalid_path).is_err());
    assert_eq!(toml::to_string(engine.config()).expect("serialize current config"), before_invalid);

    let missing_path = root.with_extension("missing.toml");
    assert!(engine.reload_config_from_file(&missing_path).is_err());
    assert_eq!(toml::to_string(engine.config()).expect("serialize current config"), before_invalid);

    let _ = std::fs::remove_file(valid_path);
    let _ = std::fs::remove_file(invalid_path);
}

#[test]
fn running_server_rejects_engine_fec_mutation_without_changing_configured_state() {
    let mut config = EngineConfig::default();
    config.engine.mode = EngineMode::Server;
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    engine.state = EngineState::Running;

    let error =
        engine.set_fec_mode(FecMode::Off).expect_err("running server mutation must be rejected");

    assert!(matches!(error, EngineError::InvalidState(EngineState::Running, _)));
    assert_eq!(engine.fec_mode(), FecMode::Auto);
}

#[test]
fn test_engine_connect_disconnect() {
    let _tun_guard = engine_tun_test_guard();
    if !crate::tun_available_for_engine_tests() {
        return;
    }
    let mut config = engine_tun_test_config();
    config.connection.remote = "127.0.0.1:4433".to_string();

    let mut engine = QuicFuscateEngine::new(config).unwrap();

    engine.start().unwrap();
    match engine.connect() {
        Ok(()) => {
            assert_eq!(engine.state(), EngineState::Connected);
            engine.disconnect().unwrap();
            assert_eq!(engine.state(), EngineState::Running);
        }
        Err(_) => {
            // On hosts without a reachable test server, connect must fail closed and
            // never leave the engine in a connected state.
            assert_eq!(engine.state(), EngineState::Running);
        }
    }

    engine.stop().unwrap();
}

#[test]
fn test_runtime_transport_config_respects_enable_migration() {
    let mut enabled = EngineConfig::default();
    enabled.connection.enable_migration = true;
    let enabled_transport = build_runtime_transport_config(&enabled).expect("transport config");
    assert!(!enabled_transport.disable_active_migration);

    let mut disabled = EngineConfig::default();
    disabled.connection.enable_migration = false;
    let disabled_transport = build_runtime_transport_config(&disabled).expect("transport config");
    assert!(disabled_transport.disable_active_migration);
}

#[test]
fn runtime_transport_config_combines_early_data_flags() {
    let mut connection_flag = EngineConfig::default();
    connection_flag.connection.enable_0rtt = true;
    assert!(build_runtime_transport_config(&connection_flag)
        .expect("connection early-data flag")
        .is_early_data_enabled());

    let mut transport_flag = EngineConfig::default();
    transport_flag.transport.enable_early_data = true;
    assert!(build_runtime_transport_config(&transport_flag)
        .expect("transport early-data flag")
        .is_early_data_enabled());
}

#[test]
fn test_runtime_transport_config_carries_migration_policy() {
    let mut config = EngineConfig::default();
    config.connection.migration_cwnd_reduction_factor = 0.25;
    config.connection.migration_cooldown_ms = 0;
    config.connection.migration_probe_target =
        crate::transport::MigrationProbeTarget::ReducedWindow;

    let transport = build_runtime_transport_config(&config).expect("transport config");
    let policy = transport.migration_policy();
    assert_eq!(policy.port_rebinding_cwnd_factor, 0.25);
    assert_eq!(policy.cooldown, Duration::ZERO);
    assert_eq!(policy.probe_target, crate::transport::MigrationProbeTarget::ReducedWindow);
}

#[test]
fn test_runtime_transport_config_rejects_missing_ca_file() {
    let mut config = EngineConfig::default();
    config.connection.ca_file = std::env::temp_dir()
        .join(format!("quicfuscate-missing-engine-ca-{}.pem", std::process::id()))
        .to_string_lossy()
        .into_owned();

    let error = match build_runtime_transport_config(&config) {
        Err(error) => error,
        Ok(_) => panic!("a configured CA path must fail closed when it cannot be loaded"),
    };
    assert!(matches!(error, EngineError::Config(_)));
}

#[test]
fn test_runtime_transport_config_carries_all_traffic_analysis_policies() {
    let active = crate::transport::config::TrafficAnalysisPolicy {
        defense: crate::transport::config::TrafficAnalysisDefense::FullPadding,
        chaff_rate_pps: 25,
        chaff_size_bytes: 1200,
        constant_rate_pps: 0,
        idle_timeout_ms: 30_000,
        ramp_down_ms: 5_000,
    };
    let qkey_ceiling = crate::transport::config::TrafficAnalysisPolicy {
        defense: crate::transport::config::TrafficAnalysisDefense::ConstantRate,
        chaff_rate_pps: 500,
        chaff_size_bytes: 1400,
        constant_rate_pps: 100,
        idle_timeout_ms: 60_000,
        ramp_down_ms: 10_000,
    };
    let intelligent_ceiling = crate::transport::config::TrafficAnalysisPolicy {
        defense: crate::transport::config::TrafficAnalysisDefense::FullPadding,
        chaff_rate_pps: 10,
        chaff_size_bytes: 1000,
        constant_rate_pps: 0,
        idle_timeout_ms: 20_000,
        ramp_down_ms: 2_000,
    };
    let mut config = EngineConfig::default();
    config.transport.traffic_analysis = active;
    config.transport.qkey_traffic_analysis_ceiling = qkey_ceiling;
    config.transport.intelligent_traffic_analysis_ceiling = intelligent_ceiling;

    let transport = build_runtime_transport_config(&config).expect("transport config");
    assert_eq!(transport.traffic_analysis_policy(), active);
    assert_eq!(transport.qkey_traffic_analysis_ceiling(), qkey_ceiling);
    assert_eq!(transport.intelligent_traffic_analysis_ceiling(), intelligent_ceiling);
}

/// A stop that cannot reap the server loop must not report a clean shutdown.
///
/// The join previously timed out with a warning and the engine still published `Stopped`,
/// while the loop could still hold listeners, sessions, and descriptors.
#[test]
fn stop_reports_an_error_when_the_server_loop_cannot_be_reaped() {
    let mut engine = QuicFuscateEngine::new(engine_tun_test_config()).expect("engine");
    engine.set_state(EngineState::Running);
    // A loop that never exits, standing in for a runtime that outlived its shutdown budget.
    let (block_tx, block_rx) = crossbeam_channel::bounded::<()>(1);
    engine.server_loop_handle = Some(
        std::thread::Builder::new()
            .name("test-unreapable-server-loop".to_string())
            .spawn(move || {
                let _ = block_rx.recv();
            })
            .expect("spawn test loop"),
    );
    engine.config.engine.shutdown_timeout_ms = 50;

    let outcome = engine.stop();

    assert!(
        outcome.is_err(),
        "an unreaped server loop must surface as an error, not a clean Stopped"
    );
    assert_eq!(
        engine.state(),
        EngineState::Error,
        "the published state must not claim the engine stopped"
    );

    // Release the loop so the test leaves no live thread behind.
    let _ = block_tx.send(());
}

#[test]
fn test_engine_server_start_stop_runs_standalone_runtime() {
    let _tun_guard = engine_tun_test_guard();
    let cert_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("config/local/dev-certs/admin-local-20260208_213140.crt");
    let key_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("config/local/dev-certs/admin-local-20260208_213140.key");
    if !cert_path.exists() || !key_path.exists() {
        return;
    }
    if !crate::tun_available_for_engine_tests() {
        return;
    }

    let mut config = engine_tun_test_config();
    config.engine.mode = EngineMode::Server;
    config.connection.remote = "127.0.0.1:0".to_string();
    config.connection.cert_file = cert_path.to_string_lossy().into_owned();
    config.connection.key_file = key_path.to_string_lossy().into_owned();
    let mut engine = QuicFuscateEngine::new(config).unwrap();
    engine.start().unwrap();
    assert_eq!(engine.state(), EngineState::Running);
    assert!(engine.server_loop_handle.is_some());
    assert!(engine.server_loop_shutdown_tx.is_some());
    assert!(engine.server_metrics.is_some());
    std::thread::sleep(std::time::Duration::from_millis(25));
    assert!(engine.is_running());

    engine.stop().unwrap();
    assert_eq!(engine.state(), EngineState::Stopped);
    assert!(!engine.is_running());
}

#[test]
fn test_engine_start_failure_enters_error_state() {
    let mut engine = QuicFuscateEngine::new(EngineConfig::default()).unwrap();
    engine.config.engine.mode = EngineMode::Server;
    engine.config.connection.remote = "not-a-socket-address".to_string();

    assert!(matches!(engine.start(), Err(EngineError::Config(_))));
    assert_eq!(engine.state(), EngineState::Error);
    engine.stop().unwrap();
    assert_eq!(engine.state(), EngineState::Stopped);
}

#[test]
fn test_invalid_state_transitions() {
    let _tun_guard = engine_tun_test_guard();
    if !crate::tun_available_for_engine_tests() {
        return;
    }
    let config = engine_tun_test_config();
    let mut engine = QuicFuscateEngine::new(config).unwrap();

    // Can't connect before start
    assert!(engine.connect().is_err());

    // Can't disconnect before connect
    engine.start().unwrap();
    assert!(engine.disconnect().is_err());
}

struct TestCallback {
    state_changed: Arc<AtomicBool>,
}

impl EngineCallback for TestCallback {
    fn on_state_change(&self, _old: EngineState, _new: EngineState) {
        self.state_changed.store(true, Ordering::SeqCst);
    }
}

#[test]
fn test_callbacks() {
    let _tun_guard = engine_tun_test_guard();
    if !crate::tun_available_for_engine_tests() {
        return;
    }
    let config = engine_tun_test_config();
    let mut engine = QuicFuscateEngine::new(config).unwrap();

    let state_changed = Arc::new(AtomicBool::new(false));
    let callback = TestCallback { state_changed: state_changed.clone() };

    engine.add_callback(callback);
    engine.start().unwrap();

    assert!(state_changed.load(Ordering::SeqCst));
}

#[test]
fn test_server_refresh_stats_projects_runtime_owned_server_metrics() {
    let mut engine = QuicFuscateEngine::new(EngineConfig::default()).expect("engine");
    let server_metrics = Arc::new(Metrics::new());
    server_metrics.record_egress_datagram(100);
    server_metrics.record_egress_datagram(10);
    server_metrics.record_egress_datagram(1);
    server_metrics.record_ingress_datagram(200);
    server_metrics.record_ingress_datagram(20);
    server_metrics.record_ingress_datagram(1);
    server_metrics.record_ingress_datagram(1);
    server_metrics.clients_active.store(5, Ordering::Relaxed);
    engine.server_metrics = Some(server_metrics.clone());

    let global = crate::instrumentation::global();
    global.transport.record_rtt(123_000);
    global.transport.record_packet_out();
    global.transport.record_packet_loss();

    engine.refresh_stats();

    assert_eq!(engine.stats.bytes_sent.load(Ordering::Relaxed), 111);
    assert_eq!(engine.stats.bytes_received.load(Ordering::Relaxed), 222);
    assert_eq!(engine.stats.packets_sent.load(Ordering::Relaxed), 3);
    assert_eq!(engine.stats.packets_received.load(Ordering::Relaxed), 4);
    assert_eq!(engine.stats.active_streams.load(Ordering::Relaxed), 5);
    assert_eq!(engine.stats.rtt_ms.load(Ordering::Relaxed), 0);
    assert_eq!(engine.stats.loss_percent.load(Ordering::Relaxed), 0);
    assert_eq!(engine.stats.data_plane_ready.load(Ordering::Relaxed), 1);
    assert_eq!(engine.stats.data_plane_faults.load(Ordering::Relaxed), 0);

    server_metrics.record_tun_data_plane_fault();
    engine.refresh_stats();
    assert_eq!(engine.stats.data_plane_ready.load(Ordering::Relaxed), 0);
    assert_eq!(engine.stats.data_plane_faults.load(Ordering::Relaxed), 1);
}

#[test]
fn data_plane_faults_are_typed_and_displayable() {
    let fault = DataPlaneFault::TunWrite {
        component: "server MASQUE downlink".to_string(),
        error: "device closed".to_string(),
    };

    assert_eq!(fault.to_string(), "TUN write failed (server MASQUE downlink): device closed");
    assert_eq!(
        EngineError::DataPlane(fault.clone()).to_string(),
        "Data-plane error: TUN write failed (server MASQUE downlink): device closed"
    );
    assert_eq!(DisconnectReason::DataPlane(fault.clone()), DisconnectReason::DataPlane(fault));
}

#[test]
fn test_check_heartbeat_returns_false_when_not_connected() {
    let mut config = EngineConfig::default();
    config.security.heartbeat_timeout_ms = 1000;
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    // Engine is in Created state, not Connected
    assert!(!engine.check_heartbeat());
}

#[test]
fn test_check_heartbeat_disabled_when_timeout_zero() {
    let mut config = EngineConfig::default();
    config.security.heartbeat_timeout_ms = 0;
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    // Even if we forced state to Connected, heartbeat=0 means disabled
    engine.state = EngineState::Connected;
    assert!(!engine.check_heartbeat());
}

#[test]
fn test_security_config_defaults() {
    let config = EngineConfig::default();
    // Kill switch disabled by default (safe default)
    assert!(!config.security.kill_switch);
    // Heartbeat timeout default is 30s
    assert_eq!(config.security.heartbeat_timeout_ms, 30_000);
    // Cleanup on start disabled by default
    assert!(!config.security.cleanup_firewall_on_start);
}

#[test]
fn test_handle_connection_loss_no_op_when_not_connected() {
    let mut engine = QuicFuscateEngine::new(EngineConfig::default()).expect("engine");
    // Engine is in Created state - handle_connection_loss should be a no-op
    engine.handle_connection_loss(DisconnectReason::Timeout);
    // State should remain Created
    assert_eq!(engine.state(), EngineState::Created);
}

#[test]
fn a_loss_is_pending_until_it_was_serviced() {
    let mut config = EngineConfig::default();
    config.engine.mode = EngineMode::Client;
    let mut engine = QuicFuscateEngine::new(config.clone()).expect("engine");
    let runtime = ClientRuntime::new(config).expect("runtime");
    runtime.lose_for_test(DisconnectReason::Timeout);
    engine.client_runtime = Some(runtime);
    assert_eq!(engine.pending_connection_loss(), None, "nothing was connected");

    engine.state = EngineState::Connected;
    assert_eq!(engine.state(), EngineState::Running, "a lost connection is no connection");
    assert_eq!(engine.pending_connection_loss(), Some(DisconnectReason::Timeout));
    assert_eq!(engine.connection_loss_message().as_deref(), Some("the server no longer answers"));
    assert!(engine.recovery_after_loss(std::time::Instant::now()).is_some());
    assert!(engine.service_connection_health().expect("service"));
    assert_eq!(engine.recovery_after_loss(std::time::Instant::now()), None);
    assert_eq!(engine.pending_connection_loss(), None);
    assert!(!engine.service_connection_health().expect("service"), "nothing is left to do");
}

fn outer_hop_test_config(mode: qf_engine_types::StealthMode) -> EngineConfig {
    let mut config = EngineConfig::default();
    config.engine.mode = EngineMode::Client;
    config.stealth.mode = mode;
    config.connection.remote = "203.0.113.10:4433".to_string();
    config.connection.qkey_token = Some(qf_engine_types::QKeyToken::new("ab".repeat(16)));
    config.connection.outer_hop = qf_engine_types::OuterHop::Masque;
    config.connection.outer_hop_relay = Some(qf_engine_types::HopConfig {
        label: "edge".to_string(),
        endpoint: "relay.example.com:4433".to_string(),
        sni: "relay.example.com".to_string(),
        qkey_id: "0123456789ab".to_string(),
        qkey_token_ref: "env:QF_RELAY_QKEY".to_string(),
        role: qf_engine_types::HopRole::Relay,
        ..qf_engine_types::HopConfig::default()
    });
    config
}

#[test]
fn outer_hop_fallback_synthesizes_two_hop_circuit_once() {
    let config = outer_hop_test_config(qf_engine_types::StealthMode::Stealth);
    config.validate().expect("armed fallback validates");

    let fallback = outer_hop_fallback_config(&config)
        .expect("synthesis")
        .expect("fallback plan exists for stealth mode");
    fallback.validate().expect("synthesized config stays canonical");

    let circuit = fallback.circuit.as_ref().expect("fallback circuit");
    assert_eq!(circuit.hops.len(), 2);
    assert_eq!(circuit.hops[0].role, qf_engine_types::HopRole::Relay);
    assert_eq!(circuit.hops[0].endpoint, "relay.example.com:4433");
    assert_eq!(circuit.hops[1].role, qf_engine_types::HopRole::Exit);
    assert_eq!(circuit.hops[1].endpoint, "203.0.113.10:4433");
    assert_ne!(circuit.hops[0].label, circuit.hops[1].label);
    assert!(!circuit.allow_single_hop_fallback);

    // The synthesized plan is self-contained: legacy endpoint, QKey, and the
    // outer-hop arming keys are folded into the hops exactly once.
    assert!(fallback.connection.qkey_token.is_none());
    assert_eq!(fallback.connection.outer_hop, qf_engine_types::OuterHop::None);
    assert!(fallback.connection.outer_hop_relay.is_none());
    assert!(fallback.alternate_circuit.is_none());
}

#[test]
fn outer_hop_fallback_respects_mode_and_topology_gates() {
    for mode in [
        qf_engine_types::StealthMode::Stealth,
        qf_engine_types::StealthMode::StealthMax,
        qf_engine_types::StealthMode::Dynamic,
    ] {
        assert!(
            outer_hop_fallback_config(&outer_hop_test_config(mode)).expect("synthesis").is_some(),
            "mode {} must arm the fallback",
            mode.as_str()
        );
    }
    for mode in [
        qf_engine_types::StealthMode::Off,
        qf_engine_types::StealthMode::Performance,
        qf_engine_types::StealthMode::Manual,
    ] {
        assert!(
            outer_hop_fallback_config(&outer_hop_test_config(mode)).expect("synthesis").is_none(),
            "mode {} must stay on direct UDP",
            mode.as_str()
        );
    }

    let mut none = outer_hop_test_config(qf_engine_types::StealthMode::Stealth);
    none.connection.outer_hop = qf_engine_types::OuterHop::None;
    none.connection.outer_hop_relay = None;
    assert!(outer_hop_fallback_config(&none).expect("synthesis").is_none());
}

#[test]
fn dial_failure_classification_is_fail_safe() {
    // Blackholed UDP: the assignment dial exhausts its deadline.
    assert!(dial_failure_is_reachability(&EngineError::NoAnswer(
        "timed out waiting for authenticated server assignment".to_string()
    )));

    // TLS alert / remote close / control-plane rejection: the path works,
    // the peer refused - no fallback.
    for error in [
        EngineError::Connection("client closed before receiving server assignment".to_string()),
        // The server answered the handshake and then gave no address.
        EngineError::Connection(
            "timed out waiting for authenticated server assignment".to_string(),
        ),
        EngineError::Connection("client assignment control plane rejected: bad token".to_string()),
        EngineError::DataPlane(qf_engine_types::DataPlaneFault::TransportReceive {
            component: "client assignment QUIC receive".to_string(),
            error: "tls alert: handshake failure".to_string(),
        }),
        EngineError::DataPlane(qf_engine_types::DataPlaneFault::TransportSend {
            component: "client assignment UDP send".to_string(),
            error: "sendmsg failed".to_string(),
        }),
        EngineError::DataPlane(qf_engine_types::DataPlaneFault::TunWrite {
            component: "tun".to_string(),
            error: "device closed".to_string(),
        }),
        EngineError::Io("UDP bind failed: address in use".to_string()),
    ] {
        assert!(!dial_failure_is_reachability(&error), "{error:?} must not arm the fallback");
    }
}

/// Several errors used to leave the engine in `Connecting`, so that every later attempt
/// was refused as an invalid state.
#[test]
fn a_failed_connection_attempt_can_be_repeated() {
    let mut config = EngineConfig::default();
    config.connection.remote = "127.0.0.1:9".to_string();
    config.connection.sni = "vpn.example".to_string();
    config.stealth.enable_doh = Some(false);
    let mut engine = QuicFuscateEngine::new(config).expect("engine");
    // Without `start` there is no client runtime, which is the first error after the
    // engine began to connect.
    engine.state = EngineState::Running;
    for _ in 0..2 {
        let error = engine.connect().expect_err("no runtime");
        assert!(matches!(error, EngineError::Internal(_)), "{error}");
        assert_eq!(engine.state(), EngineState::Running);
    }
}

#[test]
fn outer_hop_fallback_carries_ech_config_list_to_entry_hop() {
    // TODO-1064: the DoH-resolved ECHConfigList lives on the configured relay
    // hop and must reach the synthesized circuit's entry hop - and only that
    // hop. The exit hop (dedicated listener) never carries ECH state.
    let mut config = outer_hop_test_config(qf_engine_types::StealthMode::Stealth);
    let ech_bytes = vec![0xfe, 0x0d, 0x00, 0x20];
    config.connection.outer_hop_relay.as_mut().expect("relay").ech_config_list =
        Some(ech_bytes.clone());

    let fallback = outer_hop_fallback_config(&config).expect("synthesis").expect("fallback plan");
    let circuit = fallback.circuit.as_ref().expect("circuit");
    assert_eq!(circuit.hops[0].ech_config_list.as_deref(), Some(ech_bytes.as_slice()));
    assert!(circuit.hops[1].ech_config_list.is_none());
    // Runtime-injected: the field must never reach the serialized config.
    assert!(!toml::to_string(&fallback).expect("serialize").contains("ech_config_list"));
}

/// The engine client, the engine server and a mode change at runtime all project
/// the same section, so a mode name alone gives each of them the full preset.
#[test]
fn every_engine_path_runs_the_full_preset_of_the_mode() {
    let modes = [
        qf_engine_types::StealthMode::Off,
        qf_engine_types::StealthMode::Performance,
        qf_engine_types::StealthMode::Stealth,
        qf_engine_types::StealthMode::StealthMax,
        qf_engine_types::StealthMode::Manual,
        qf_engine_types::StealthMode::Dynamic,
    ];
    let config = EngineConfig::default();
    let mut engine = QuicFuscateEngine::new(config.clone()).expect("engine");
    engine.client_runtime = Some(ClientRuntime::new(config).expect("client runtime"));
    engine.state = EngineState::Running;

    for mode in modes {
        engine.set_stealth_mode(mode).unwrap_or_else(|error| panic!("{mode:?}: {error}"));
        let next = engine.client_runtime.as_ref().expect("client runtime").next_config();
        let preset = next.stealth.preset();
        assert_eq!(preset.mode.as_str(), mode.as_str());
        let client = next.stealth.to_runtime_config(&next.fingerprint_rotation);
        assert_eq!(client.expect("client projection"), preset);
        let server = build_server_runtime_profiles(next).expect("server projection");
        assert_eq!(server.stealth, preset);
        assert_eq!(server.stealth_settings.stealth.written_cover_targets(), None);
    }
}

/// A key written before a mode change stays written, a preset value does not.
#[test]
fn a_mode_change_keeps_written_keys_and_replaces_preset_values() {
    let mut engine = QuicFuscateEngine::new(EngineConfig::default()).expect("engine");
    engine.update_config(|config| config.stealth.enable_doh = Some(false)).expect("written key");
    engine.set_stealth_mode(qf_engine_types::StealthMode::StealthMax).expect("mode change");
    let config = engine.config();
    let runtime = config.stealth.to_runtime_config(&config.fingerprint_rotation).expect("runtime");
    assert_eq!(
        runtime,
        qf_stealth::StealthConfig { enable_doh: false, ..qf_stealth::StealthConfig::stealth_max() }
    );
}
