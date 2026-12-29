use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quicfuscate::core::QuicFuscateConnection;
use quicfuscate::engine::qkey;
use quicfuscate::error::ConnectionError;
use quicfuscate::fec::{wire, FecConfig, FecMode};
use quicfuscate::implementations::server::qkey_registry::{
    qkey_id as registry_qkey_id, token_sha256_hex_from_token_hex, QKeyRegistry,
};
use quicfuscate::implementations::server::{evaluate_qkey_http3_headers, QKeyHeaderAuthOutcome};
use quicfuscate::optimize::{OptimizationManager, OptimizeConfig};
use quicfuscate::stealth::StealthConfig;
use quicfuscate::transport::packet::PacketType;
use quicfuscate::transport::{Config, ConnectionId, PROTOCOL_VERSION};

struct ScopedEnvVar {
    key: &'static str,
    previous: Option<String>,
}

impl ScopedEnvVar {
    fn remove(key: &'static str) -> Self {
        let previous = std::env::var(key).ok();
        std::env::remove_var(key);
        Self { key, previous }
    }
}

impl Drop for ScopedEnvVar {
    fn drop(&mut self) {
        if let Some(previous) = &self.previous {
            std::env::set_var(self.key, previous);
        } else {
            std::env::remove_var(self.key);
        }
    }
}

struct TestTlsFiles {
    directory: PathBuf,
    ca_path: PathBuf,
}

impl TestTlsFiles {
    fn install() -> Result<Self, String> {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| format!("clock failed: {error}"))?
            .as_nanos();
        let directory = std::env::temp_dir()
            .join(format!("quicfuscate-qkey-tls-{}-{unique}", std::process::id()));
        std::fs::create_dir(&directory)
            .map_err(|error| format!("TLS fixture directory failed: {error}"))?;

        let cert_path = directory.join("server.crt");
        let key_path = directory.join("server.key");
        let ca_path = directory.join("ca.crt");
        let mut hierarchy = quicfuscate::pki::generate_hierarchy("example.com", "QuicFuscate Test")
            .map_err(|error| format!("TLS hierarchy failed: {error}"))?;
        quicfuscate::pki::write_cert_chain_pem(
            &hierarchy.server_leaf.cert_der,
            &hierarchy.intermediate_ca.cert_der,
            &cert_path,
        )
        .map_err(|error| format!("TLS certificate write failed: {error}"))?;
        quicfuscate::pki::write_key_pem(&mut hierarchy.server_leaf.key_der, &key_path)
            .map_err(|error| format!("TLS key write failed: {error}"))?;
        quicfuscate::pki::write_ca_cert_pem(&hierarchy.root_ca.cert_der, &ca_path)
            .map_err(|error| format!("TLS CA write failed: {error}"))?;

        quicfuscate::qftls::set_tls_cert_key_paths(
            cert_path.to_str().ok_or("non-UTF-8 certificate path")?,
            key_path.to_str().ok_or("non-UTF-8 key path")?,
        );
        Ok(Self { directory, ca_path })
    }

    fn install_unrelated_ca() -> Result<Self, String> {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| format!("clock failed: {error}"))?
            .as_nanos();
        let directory = std::env::temp_dir()
            .join(format!("quicfuscate-qkey-unrelated-ca-{}-{unique}", std::process::id()));
        std::fs::create_dir(&directory)
            .map_err(|error| format!("unrelated CA fixture directory failed: {error}"))?;
        let ca_path = directory.join("ca.crt");
        let hierarchy = quicfuscate::pki::generate_hierarchy("unrelated.example.com", "Unrelated")
            .map_err(|error| format!("unrelated CA hierarchy failed: {error}"))?;
        quicfuscate::pki::write_ca_cert_pem(&hierarchy.root_ca.cert_der, &ca_path)
            .map_err(|error| format!("unrelated CA write failed: {error}"))?;
        Ok(Self { directory, ca_path })
    }
}

impl Drop for TestTlsFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn mk_hex(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn mk_qkey(remote: &str, sni: &str, token_hex: &str) -> String {
    let cfg = qkey::QKeyConfig::new(remote, sni)
        .with_stealth("dynamic")
        .with_fec("auto")
        .with_token(token_hex);
    qkey::generate(&cfg)
}

#[derive(Debug)]
struct SimResult {
    authed: bool,
    server_closed: bool,
    client_closed: bool,
}

fn simulate_qkey_http3_auth(
    qkey_value: &str,
    client_token_hex: &str,
    expected_token_hex: &str,
    ca_path: Option<&Path>,
) -> Result<SimResult, String> {
    let qkey_cfg = qkey::parse(qkey_value).map_err(|e| format!("qkey parse failed: {e}"))?;
    let server_addr: std::net::SocketAddr =
        qkey_cfg.remote.parse().map_err(|e| format!("remote parse failed: {e}"))?;
    let client_addr: std::net::SocketAddr =
        "127.0.0.1:44444".parse().map_err(|e| format!("client addr parse failed: {e}"))?;

    let qkey_id = qkey::id(qkey_value);
    // Ensure our registry id derivation stays in sync.
    if registry_qkey_id(qkey_value) != qkey_id {
        return Err("qkey id derivation mismatch".to_string());
    }

    let expected_hash = token_sha256_hex_from_token_hex(expected_token_hex)
        .ok_or_else(|| "expected token hash failed".to_string())?;

    let mut reg = QKeyRegistry::new_in_memory(200, None);
    reg.insert(qkey_value.to_string(), qkey::QKeyToken::from(expected_token_hex), None)
        .map_err(|e| format!("registry insert failed: {e}"))?;
    let record = reg
        .record_for_id_token(qkey_id.as_bytes())
        .ok_or_else(|| "registry lookup failed".to_string())?;
    if record.token_sha256 != expected_hash {
        return Err("registry stored token hash mismatch".to_string());
    }

    let mut client_transport =
        Config::new_with_version(PROTOCOL_VERSION).map_err(|e| format!("{e:?}"))?;
    if let Some(ca_path) = ca_path {
        let ca_path_str = ca_path.to_str().ok_or("non-UTF-8 CA path")?;
        client_transport
            .load_verify_locations_from_file(ca_path_str)
            .map_err(|error| format!("client CA load failed: {error}"))?;
    }
    client_transport.set_initial_token(Some(qkey_id.as_bytes().to_vec()));
    // Tests run in-memory without real pacing. Use a large CWND to avoid artificial stalls.
    client_transport.set_initial_congestion_window_packets(10_000);

    // The QKey assertion exercises the real H3 authentication headers. Performance
    // selects outer FEC framing so this wire parser can verify source and repair packets;
    // Stealth mode intentionally carries FEC inside QUIC frames instead.
    let stealth_config = StealthConfig::performance();
    let mut fec_config = FecConfig::product_default();
    // This auth integration also owns one explicit FEC-envelope proof. Product
    // Auto starts in Zero, so force Normal's 64-source window to produce a full
    // repair block alongside the authenticated H3 source packets.
    fec_config.initial_mode = FecMode::Normal;
    fec_config.force_on = true;
    let optimization_manager = Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default()));

    let sni = if qkey_cfg.sni.trim().is_empty() {
        server_addr.ip().to_string()
    } else {
        qkey_cfg.sni.clone()
    };

    let mut client = QuicFuscateConnection::new_client(
        &sni,
        client_addr,
        server_addr,
        client_transport,
        stealth_config.clone(),
        fec_config.clone(),
        Arc::clone(&optimization_manager),
        Some(qkey::QKeyToken::new(client_token_hex.trim().to_lowercase())),
        None,
        false,
    )
    .map_err(|error| error.to_string())?;

    let mut server: Option<QuicFuscateConnection> = None;
    let mut server_transport =
        Config::new_with_version(PROTOCOL_VERSION).map_err(|e| format!("{e:?}"))?;
    server_transport.set_initial_congestion_window_packets(10_000);

    let mut out_client = vec![0u8; 262_144];
    let mut out_server = vec![0u8; 262_144];

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut http3_sent = false;
    let mut fec_probe_stream_id = None;
    let authed = Cell::new(false);
    let mut c2s_sent = 0u64;
    let mut s2c_sent = 0u64;
    let mut fec_probe_queued = 0u64;
    let mut fec_ready_send_attempts = 0u64;
    let mut fec_bulk_only_packets = 0u64;
    let mut fec_systematic_seen = 0u64;
    let mut fec_repair_seen = 0u64;
    let mut fec_profile_seen = None;
    let mut fec_parse_error = None;
    let mut fec_source_sequences = std::collections::BTreeSet::new();
    let mut last_h3_err: Option<String> = None;

    loop {
        if Instant::now() > deadline {
            let srv_closed = server.as_ref().map(|s| s.conn.is_closed()).unwrap_or(false);
            let cli_closed = client.conn.is_closed();
            let srv_est = server.as_ref().map(|s| s.conn.is_established()).unwrap_or(false);
            let cli_est = client.conn.is_established();
            let cli_writable = client.conn.writable().count();
            let cli_readable = client.conn.readable().count();
            let srv_readable = server.as_ref().map(|s| s.conn.readable().count()).unwrap_or(0);
            let client_fec = client.fec_telemetry_snapshot();
            let client_fec_wire_ready = client.conn.post_handshake_datagram_ready().ok();
            let cli_tls = client.conn.tls_handshake_complete();
            let srv_tls = server.as_ref().map(|s| s.conn.tls_handshake_complete()).unwrap_or(false);
            return Err(format!(
                "timeout (server_created={}, c2s_sent={}, s2c_sent={}, fec_probe_queued={}, fec_ready_send_attempts={}, fec_bulk_only_packets={}, fec_systematic_seen={}, fec_repair_seen={}, fec_profile_seen={:?}, fec_parse_error={:?}, fec_source_sequences={:?}, http3_sent={}, authed={}, client_established={}, server_established={}, client_tls={}, server_tls={}, client_closed={}, server_closed={}, cli_writable={}, cli_readable={}, srv_readable={}, fec_state={:?}, fec_wire_ready={:?}, last_h3_err={})",
                server.is_some(),
                c2s_sent,
                s2c_sent,
                fec_probe_queued,
                fec_ready_send_attempts,
                fec_bulk_only_packets,
                fec_systematic_seen,
                fec_repair_seen,
                fec_profile_seen,
                fec_parse_error,
                fec_source_sequences,
                http3_sent,
                authed.get(),
                cli_est,
                srv_est,
                cli_tls,
                srv_tls,
                cli_closed,
                srv_closed,
                cli_writable,
                cli_readable,
                srv_readable,
                client_fec,
                client_fec_wire_ready,
                last_h3_err.as_deref().unwrap_or("<none>")
            ));
        }

        // Create server upon first client packet.
        if server.is_none() {
            match client.send(&mut out_client) {
                Ok(len) if len > 0 => {
                    let (hdr, _) =
                        quicfuscate::transport::packet::parse_header(&out_client[..len], 0)
                            .map_err(|e| format!("parse header failed: {e:?}"))?;
                    if hdr.ty != PacketType::Initial {
                        return Err("expected initial packet".to_string());
                    }
                    let token = hdr.token.unwrap_or_default();
                    if token.as_slice() != qkey_id.as_bytes() {
                        return Err("initial token mismatch".to_string());
                    }

                    // Server needs to know the original destination connection ID (client-chosen)
                    // so it can complete the handshake correctly.
                    let odcid = ConnectionId::from_ref(&hdr.dcid);
                    let scid =
                        ConnectionId::from_ref(&[1; quicfuscate::transport::MAX_CONN_ID_LEN]);
                    let mut srv = QuicFuscateConnection::new_server(
                        &scid,
                        Some(&odcid),
                        server_addr,
                        client_addr,
                        &mut server_transport,
                        stealth_config.clone(),
                        fec_config.clone(),
                        Arc::clone(&optimization_manager),
                    )
                    .map_err(|error| error.to_string())?;

                    // Feed first packet into server.
                    match srv.recv(&out_client[..len]) {
                        Ok(_) => {}
                        Err(ConnectionError::Done) => {}
                        Err(e) => return Err(format!("server recv failed: {e:?}")),
                    }
                    server = Some(srv);
                }
                Ok(_) => {}
                Err(ConnectionError::Done) => {}
                Err(e) => return Err(format!("client send failed: {e:?}")),
            }
        }

        // Drive client -> server
        for _ in 0..16 {
            let fec_ready_before_send = client
                .conn
                .post_handshake_datagram_ready()
                .map_err(|error| format!("pre-send FEC readiness failed: {error}"))?;
            let (len, send_info) = match client.send_with_info(&mut out_client) {
                Ok(value) => value,
                Err(ConnectionError::Done) => break,
                Err(e) => return Err(format!("client send failed: {e:?}")),
            };
            if len == 0 {
                break;
            }
            if len > client.conn.max_send_udp_payload_size() {
                return Err(format!(
                    "client datagram exceeded path MTU: {len} > {}",
                    client.conn.max_send_udp_payload_size()
                ));
            }
            if fec_ready_before_send {
                fec_ready_send_attempts = fec_ready_send_attempts.saturating_add(1);
            }
            if send_info.bulk_only {
                fec_bulk_only_packets = fec_bulk_only_packets.saturating_add(1);
            }
            if let Some(ref mut srv) = server {
                c2s_sent = c2s_sent.saturating_add(1);
                match wire::parse_packet(&out_client[..len]) {
                    Ok(parsed) => {
                        fec_profile_seen = Some(parsed.meta.profile);
                        if parsed.meta.systematic {
                            fec_systematic_seen = fec_systematic_seen.saturating_add(1);
                            fec_source_sequences.insert(parsed.meta.sequence);
                        } else {
                            fec_repair_seen = fec_repair_seen.saturating_add(1);
                        }
                    }
                    Err(error) if wire::is_framed(&out_client[..len]) => {
                        fec_parse_error = Some(error);
                    }
                    Err(_) => {}
                }
                match srv.recv(&out_client[..len]) {
                    Ok(_) => {}
                    Err(ConnectionError::Done) => {}
                    Err(e) => return Err(format!("server recv failed: {e:?}")),
                }
                while srv.conn.dgram_recv_vec().is_ok() {}
            }
        }

        // Drive server -> client
        if let Some(ref mut srv) = server {
            for _ in 0..16 {
                let len = match srv.send(&mut out_server) {
                    Ok(v) => v,
                    Err(ConnectionError::Done) => break,
                    Err(e) => return Err(format!("server send failed: {e:?}")),
                };
                if len == 0 {
                    break;
                }
                if len > srv.conn.max_send_udp_payload_size() {
                    return Err(format!(
                        "server datagram exceeded path MTU: {len} > {}",
                        srv.conn.max_send_udp_payload_size()
                    ));
                }
                s2c_sent = s2c_sent.saturating_add(1);
                match client.recv(&out_server[..len]) {
                    Ok(_) => {}
                    Err(ConnectionError::Done) => {}
                    Err(e) => return Err(format!("client recv failed: {e:?}")),
                }
            }
        }

        // Flush client ACKs / responses generated by the server->client flight above.
        if let Some(ref mut srv) = server {
            for _ in 0..16 {
                let len = match client.send(&mut out_client) {
                    Ok(value) => value,
                    Err(ConnectionError::Done) => break,
                    Err(e) => return Err(format!("client send failed: {e:?}")),
                };
                if len == 0 {
                    break;
                }
                if len > client.conn.max_send_udp_payload_size() {
                    return Err(format!(
                        "client datagram exceeded path MTU: {len} > {}",
                        client.conn.max_send_udp_payload_size()
                    ));
                }
                c2s_sent = c2s_sent.saturating_add(1);
                match wire::parse_packet(&out_client[..len]) {
                    Ok(parsed) => {
                        fec_profile_seen = Some(parsed.meta.profile);
                        if parsed.meta.systematic {
                            fec_systematic_seen = fec_systematic_seen.saturating_add(1);
                            fec_source_sequences.insert(parsed.meta.sequence);
                        } else {
                            fec_repair_seen = fec_repair_seen.saturating_add(1);
                        }
                    }
                    Err(error) if wire::is_framed(&out_client[..len]) => {
                        fec_parse_error = Some(error);
                    }
                    Err(_) => {}
                }
                match srv.recv(&out_client[..len]) {
                    Ok(_) => {}
                    Err(ConnectionError::Done) => {}
                    Err(e) => return Err(format!("server recv failed: {e:?}")),
                }
            }
        }

        if client.conn.is_established() && !client.conn.tls_handshake_complete() {
            return Err("client reported established before TLS completed".to_string());
        }
        if server
            .as_ref()
            .is_some_and(|srv| srv.conn.is_established() && !srv.conn.tls_handshake_complete())
        {
            return Err("server reported established before TLS completed".to_string());
        }

        if server.is_some() && !http3_sent && client.conn.is_established() {
            match client.send_http3_request("/auth-check") {
                Ok(_) => match client.open_http3_stream_post("/fec-proof") {
                    Ok(stream_id) => {
                        let _ = client.poll_http3();
                        fec_probe_stream_id = Some(stream_id);
                        http3_sent = true;
                    }
                    Err(error) => last_h3_err = Some(format!("fec_stream_open_failed: {error:?}")),
                },
                Err(e) => last_h3_err = Some(format!("{e:?}")),
            }
        }

        if let Some(stream_id) = fec_probe_stream_id {
            let fec_ready = client
                .conn
                .post_handshake_datagram_ready()
                .map_err(|error| format!("post-handshake FEC gate failed: {error}"))?;
            if fec_ready {
                for _ in 0..80 {
                    let probe = [fec_probe_queued as u8; 900];
                    let fin = fec_probe_queued == 79;
                    if let Err(error) = client.http3_send_body_chunk(stream_id, &probe, fin) {
                        return Err(format!("FEC proof body queue failed: {error}"));
                    }
                    fec_probe_queued = fec_probe_queued.saturating_add(1);
                }
                fec_probe_stream_id = None;
            }
        }

        if let Some(ref mut srv) = server {
            let expected = expected_hash.clone();
            let should_close: Cell<Option<&'static [u8]>> = Cell::new(None);

            let poll_res = srv.poll_http3_with_headers(
                |_sid, headers| {
                    if authed.get() {
                        return;
                    }
                    match evaluate_qkey_http3_headers(headers, Some(expected.trim()), false) {
                        QKeyHeaderAuthOutcome::Authenticated => authed.set(true),
                        QKeyHeaderAuthOutcome::Reject(reason) => should_close.set(Some(reason)),
                        QKeyHeaderAuthOutcome::Unchanged => {}
                    }
                },
                |_sid, _data| {
                    // No-op: this test only validates auth on headers.
                },
            );
            if let Err(e) = poll_res {
                last_h3_err = Some(format!("server_h3_poll_failed: {e:?}"));
            }

            if let Some(reason) = should_close.get() {
                let _ = srv.conn.close(true, 0x0, reason);
            }
        }

        if authed.get() && fec_repair_seen > 0 {
            let srv_closed = server.as_ref().map(|s| s.conn.is_closed()).unwrap_or(false);
            let cli_closed = client.conn.is_closed();
            return Ok(SimResult {
                authed: true,
                server_closed: srv_closed,
                client_closed: cli_closed,
            });
        }

        let srv_closed = server.as_ref().map(|s| s.conn.is_closed()).unwrap_or(false);
        let cli_closed = client.conn.is_closed();
        if srv_closed || cli_closed {
            // A rejected certificate closes the connection with a TLS alert.
            if let Some(error @ ConnectionError::TlsError(_)) = client.conn.local_error() {
                return Err(error.to_string());
            }
            return Ok(SimResult {
                authed: false,
                server_closed: srv_closed,
                client_closed: cli_closed,
            });
        }

        client.update_state();
        if let Some(ref mut srv) = server {
            srv.update_state();
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn qkey_http3_auth_accepts_valid_and_rejects_invalid_token() {
    // This integration test drives a full QUIC + TLS + HTTP/3 simulation in-memory.
    // Some platforms / toolchains use a relatively small default test thread stack which can
    // overflow under heavy protocol state machines. Run the simulation on a dedicated thread
    // with an explicit stack size so the test is stable and does not rely on env vars.
    let res = std::thread::Builder::new()
        .name("qkey_auth_integration".to_string())
        .stack_size(32 * 1024 * 1024)
        .spawn(|| {
            let good_token = mk_hex('a');
            let bad_token = mk_hex('b');

            let qkey_value = mk_qkey("127.0.0.1:4433", "example.com", &good_token);

            #[cfg(debug_assertions)]
            {
                let _verify_guard = ScopedEnvVar::remove("QUICFUSCATE_ALLOW_INVALID_CERTS");
                let error = simulate_qkey_http3_auth(&qkey_value, &good_token, &good_token, None)
                    .expect_err("untrusted server certificate must fail before HTTP/3 auth");
                assert!(
                    error.contains("invalid peer certificate"),
                    "unexpected certificate failure: {error}"
                );
            }

            let _tls_files = TestTlsFiles::install().expect("verified TLS fixture must install");
            let _unrelated_ca =
                TestTlsFiles::install_unrelated_ca().expect("unrelated CA fixture must install");
            let _verify_guard = ScopedEnvVar::remove("QUICFUSCATE_ALLOW_INVALID_CERTS");

            // Valid
            let ok = simulate_qkey_http3_auth(
                &qkey_value,
                &good_token,
                &good_token,
                Some(_tls_files.ca_path.as_path()),
            )
            .expect("simulation must run");
            assert!(ok.authed);
            assert!(!ok.server_closed);

            // A second client using a different valid CA must not inherit the first client's
            // trust root. The old process-global first-writer-wins path made this handshake
            // succeed by silently reusing `_tls_files.ca_path`.
            let isolated = simulate_qkey_http3_auth(
                &qkey_value,
                &good_token,
                &good_token,
                Some(_unrelated_ca.ca_path.as_path()),
            )
            .expect_err("unrelated client CA must reject the server certificate");
            assert!(
                isolated.contains("invalid peer certificate") || isolated.contains("UnknownIssuer"),
                "unexpected isolated CA failure: {isolated}"
            );

            // Invalid token for auth header (but same initial token id)
            let bad = simulate_qkey_http3_auth(
                &qkey_value,
                &bad_token,
                &good_token,
                Some(_tls_files.ca_path.as_path()),
            )
            .expect("simulation must run");
            assert!(!bad.authed);
            assert!(bad.server_closed || bad.client_closed);
        })
        .expect("spawn simulation thread")
        .join();

    if let Err(panic) = res {
        std::panic::resume_unwind(panic);
    }
}
