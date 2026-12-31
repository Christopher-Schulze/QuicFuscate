#![cfg(feature = "rust-tests")]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};

use quicfuscate::core::QuicFuscateConnection;
use quicfuscate::fec::FecConfig;
use quicfuscate::optimize::{OptimizationManager, OptimizeConfig};
use quicfuscate::stealth::{OsFingerprintProfile, OsProfile, StealthConfig, StealthMode};
use quicfuscate::telemetry::PATH_MIGRATIONS;
use quicfuscate::transport::{Config, ConnectionId, MAX_CONN_ID_LEN, PROTOCOL_VERSION};

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn base_config() -> Config {
    Config::new_with_version(PROTOCOL_VERSION).expect("config")
}

struct EnvGuard {
    key: &'static str,
    prev: Option<String>,
}

impl EnvGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let prev = std::env::var(key).ok();
        unsafe {
            std::env::set_var(key, value);
        }
        Self { key, prev }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.prev.as_deref() {
            Some(value) => unsafe {
                std::env::set_var(self.key, value);
            },
            None => unsafe {
                std::env::remove_var(self.key);
            },
        }
    }
}

fn acquire_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn new_client_sets_host_header_and_defaults() {
    let local = addr(4444);
    let peer = addr(4433);
    let config = base_config();
    let stealth = StealthConfig::default();
    let fec = FecConfig::default();
    let opt = Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default()));

    let mut conn = QuicFuscateConnection::new_client(
        "example.com",
        local,
        peer,
        config,
        stealth,
        fec,
        opt,
        None,
        None,
        false,
    )
    .expect("new_client");

    assert_eq!(conn.host_header(), "example.com");
    assert_eq!(conn.stealth_manager().mode(), StealthMode::Stealth);
    assert!(!conn.masque_flow_active());
    assert_eq!(conn.rtt_ms(), 0.0);
    assert_eq!(conn.loss_rate(), 0.0);

    conn.update_state();
    assert_eq!(conn.rtt_ms(), 0.0);
    assert_eq!(conn.loss_rate(), 0.0);
}

#[test]
fn new_server_constructs_without_network() {
    let local = addr(4445);
    let peer = addr(4446);
    let mut config = base_config();
    let stealth = StealthConfig::default();
    let fec = FecConfig::default();
    let opt = Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default()));
    let scid = ConnectionId::from_ref(&[0; MAX_CONN_ID_LEN]);

    let conn = QuicFuscateConnection::new_server(
        &scid,
        Some(&scid),
        local,
        peer,
        &mut config,
        stealth,
        fec,
        opt,
    )
    .expect("new_server");
    assert!(!conn.masque_flow_active());
    assert_eq!(conn.rtt_ms(), 0.0);
    assert_eq!(conn.loss_rate(), 0.0);
}

#[test]
fn server_connection_freezes_network_profile_from_stealth_snapshot() {
    let cases = [
        (OsProfile::Linux, OsFingerprintProfile::Linux),
        (OsProfile::Windows, OsFingerprintProfile::Windows),
        (OsProfile::MacOS, OsFingerprintProfile::MacOS),
        (OsProfile::IOS, OsFingerprintProfile::MacOS),
        (OsProfile::Android, OsFingerprintProfile::Android),
    ];
    for (index, (os, expected)) in cases.into_iter().enumerate() {
        let mut config = base_config();
        let mut stealth = StealthConfig::stealth();
        stealth.initial_os = os;
        let scid_bytes = [index as u8 + 1; MAX_CONN_ID_LEN];
        let scid = ConnectionId::from_ref(&scid_bytes);
        let conn = QuicFuscateConnection::new_server(
            &scid,
            Some(&scid),
            addr(4500 + index as u16 * 2),
            addr(4501 + index as u16 * 2),
            &mut config,
            stealth,
            FecConfig::default(),
            Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default())),
        )
        .expect("server connection");
        assert_eq!(conn.tunnel_ingress_profile(), expected);
    }
}

#[test]
fn server_connection_honors_explicit_network_profile_disable() {
    let mut config = base_config();
    let mut stealth = StealthConfig::stealth();
    stealth.initial_os = OsProfile::Windows;
    stealth.enable_network_fingerprint_normalization = false;
    let scid = ConnectionId::from_ref(&[9; MAX_CONN_ID_LEN]);

    let conn = QuicFuscateConnection::new_server(
        &scid,
        Some(&scid),
        addr(4520),
        addr(4521),
        &mut config,
        stealth,
        FecConfig::default(),
        Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default())),
    )
    .expect("server connection");

    assert_eq!(conn.tunnel_ingress_profile(), OsFingerprintProfile::Disabled);

    let mut config = base_config();
    let mut stealth = StealthConfig::off();
    stealth.enable_network_fingerprint_normalization = true;
    let scid = ConnectionId::from_ref(&[10; MAX_CONN_ID_LEN]);
    let conn = QuicFuscateConnection::new_server(
        &scid,
        Some(&scid),
        addr(4522),
        addr(4523),
        &mut config,
        stealth,
        FecConfig::default(),
        Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default())),
    )
    .expect("off-mode server connection");
    assert_eq!(conn.tunnel_ingress_profile(), OsFingerprintProfile::Disabled);
}

#[test]
fn update_state_applies_validated_path_migrations_and_updates_peer() {
    let local = addr(4450);
    let peer = addr(4451);
    let config = base_config();
    let stealth = StealthConfig::default();
    let fec = FecConfig::default();
    let opt = Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default()));

    let mut conn = QuicFuscateConnection::new_client(
        "example.com",
        local,
        peer,
        config,
        stealth,
        fec,
        opt,
        None,
        None,
        false,
    )
    .expect("new_client");

    let new_local = addr(4452);
    let new_peer = addr(4453);
    let before = PATH_MIGRATIONS.get();
    conn.conn.migrate(new_local, new_peer).expect("migrate");
    let (_, pending_local, pending_peer, challenge) =
        conn.conn.pending_path_validation_for_test().expect("pending validation");
    conn.conn.receive_path_response_for_test(pending_local, pending_peer, challenge);
    conn.update_state();
    let after = PATH_MIGRATIONS.get();

    assert!(after > before, "expected validated path migrations to increment");
    assert_eq!(conn.peer_addr, new_peer);
}

#[test]
fn update_state_keeps_ack_and_pacing_owned_outside_fec_when_controller_disabled() {
    let _env_lock = acquire_env_lock();
    let _controller = EnvGuard::set("QUICFUSCATE_BRAIN", "0");

    let local = addr(4454);
    let peer = addr(4455);
    let config = base_config();
    let stealth = StealthConfig::default();
    let fec = FecConfig::default();
    let opt = Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default()));

    let mut conn = QuicFuscateConnection::new_client(
        "example.com",
        local,
        peer,
        config,
        stealth,
        fec,
        opt,
        None,
        None,
        false,
    )
    .expect("new_client");

    conn.conn.set_ack_eliciting_threshold(9);
    conn.conn.set_external_pacing_for_test(true);

    conn.update_state();

    assert_eq!(conn.conn.ack_eliciting_threshold(), 9);
    assert!(conn.conn.external_pacing_enabled());
}
