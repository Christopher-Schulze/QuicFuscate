use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zeroize::Zeroize;

#[cfg(feature = "rcgen")]
struct IdentityFixture {
    directory: std::path::PathBuf,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
}

#[cfg(feature = "rcgen")]
impl IdentityFixture {
    fn new(label: &str) -> Self {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test clock must be after the Unix epoch")
            .as_nanos();
        let directory = std::env::temp_dir()
            .join(format!("quicfuscate-qftls-identity-{}-{label}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("create TLS identity fixture directory");
        let cert_path = directory.join("server.crt");
        let key_path = directory.join("server.key");
        let mut hierarchy =
            crate::pki::generate_hierarchy("localhost", label).expect("generate TLS fixture");
        crate::pki::write_cert_chain_pem(
            &hierarchy.server_leaf.cert_der,
            &hierarchy.intermediate_ca.cert_der,
            &cert_path,
        )
        .expect("write TLS certificate fixture");
        crate::pki::write_key_pem(&mut hierarchy.server_leaf.key_der, &key_path)
            .expect("write TLS private-key fixture");
        Self { directory, cert_path, key_path }
    }
}

#[cfg(feature = "rcgen")]
impl Drop for IdentityFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[cfg(feature = "rcgen")]
#[test]
fn preload_identity_duplicate_and_conflict_contract_is_isolated() {
    const CHILD_ENV: &str = "QUICFUSCATE_QFTLS_PRELOAD_CHILD";
    const TEST_NAME: &str =
        "qftls::tests::preload_identity_duplicate_and_conflict_contract_is_isolated";

    if std::env::var_os(CHILD_ENV).is_some() {
        let first = IdentityFixture::new("first");
        let mismatched = IdentityFixture::new("mismatched");
        let mismatch_error = preload_tls_server_identity(
            first.cert_path.to_str().expect("fixture certificate path is UTF-8"),
            mismatched.key_path.to_str().expect("fixture key path is UTF-8"),
            true,
        )
        .expect_err("a certificate and unrelated private key must be rejected");
        assert!(matches!(
            mismatch_error,
            ConnectionError::TlsError(message)
                if message.contains("correspondence validation failed")
        ));

        let first_status = preload_tls_server_identity(
            first.cert_path.to_str().expect("fixture certificate path is UTF-8"),
            first.key_path.to_str().expect("fixture key path is UTF-8"),
            true,
        )
        .expect("first TLS identity must preload");
        assert!(matches!(
            first_status,
            TlsIdentityPreloadStatus::Loaded {
                key_lock: TlsKeyLockStatus::Locked
                    | TlsKeyLockStatus::CoveredByProcess
                    | TlsKeyLockStatus::Unavailable
            }
        ));

        let same_status = preload_tls_server_identity(
            first.cert_path.to_str().expect("fixture certificate path is UTF-8"),
            first.key_path.to_str().expect("fixture key path is UTF-8"),
            true,
        )
        .expect("same TLS identity must be idempotent");
        assert_eq!(same_status, TlsIdentityPreloadStatus::AlreadyLoaded);

        let conflict = IdentityFixture::new("conflict");
        let error = preload_tls_server_identity(
            conflict.cert_path.to_str().expect("fixture certificate path is UTF-8"),
            conflict.key_path.to_str().expect("fixture key path is UTF-8"),
            true,
        )
        .expect_err("a different TLS identity must be rejected");
        assert!(matches!(
            error,
            ConnectionError::TlsError(message)
                if message.contains("different certificate or private key")
        ));

        // Every client shares the settings. Those with early data are others.
        let config = |early| {
            rustls_provider::RustlsProviderImpl::server_config(early).expect("server settings")
        };
        for early in [false, true] {
            assert!(std::sync::Arc::ptr_eq(&config(early), &config(early)));
            assert_eq!(config(early).max_early_data_size > 0, early);
        }
        return;
    }

    let output =
        std::process::Command::new(std::env::current_exe().expect("resolve qftls test executable"))
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_ENV, "1")
            .env("RUST_TEST_THREADS", "1")
            .output()
            .expect("spawn isolated qftls preload test");
    assert!(
        output.status.success(),
        "isolated qftls preload test failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn preloaded_identity_publication_releases_rejected_values() {
    let slot = OnceLock::new();
    let first = PreloadedServerIdentity::new(
        b"first-cert".to_vec(),
        Zeroizing::new(b"first-key".to_vec()),
        true,
    );
    assert!(matches!(
        publish_preloaded_identity(&slot, first),
        Ok(TlsIdentityPreloadStatus::Loaded { .. })
    ));

    let same = PreloadedServerIdentity::new(
        b"first-cert".to_vec(),
        Zeroizing::new(b"first-key".to_vec()),
        true,
    );
    assert_eq!(
        publish_preloaded_identity(&slot, same),
        Ok(TlsIdentityPreloadStatus::AlreadyLoaded)
    );

    let conflict = PreloadedServerIdentity::new(
        b"other-cert".to_vec(),
        Zeroizing::new(b"other-key".to_vec()),
        true,
    );
    assert!(matches!(
        publish_preloaded_identity(&slot, conflict),
        Err(ConnectionError::TlsError(message))
            if message.contains("different certificate or private key")
    ));
}

#[cfg(unix)]
#[test]
fn individually_locked_key_mappings_are_page_exclusive() {
    let first = MappedKeyMaterial::new(Zeroizing::new(vec![0x31; 512]))
        .expect("allocate first page-exclusive key mapping");
    let second = MappedKeyMaterial::new(Zeroizing::new(vec![0x42; 512]))
        .expect("allocate second page-exclusive key mapping");
    // SAFETY: sysconf accepts the documented _SC_PAGESIZE selector and has
    // no pointer arguments or retained ownership.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };

    assert!(page_size > 0, "Unix page size must be positive");
    let page_size = usize::try_from(page_size).expect("positive page size fits usize");
    assert_eq!(first.ptr.addr() % page_size, 0);
    assert_eq!(second.ptr.addr() % page_size, 0);
    assert_ne!(first.ptr.addr(), second.ptr.addr());
    assert!(first.as_slice().iter().all(|byte| *byte == 0x31));
    assert!(second.as_slice().iter().all(|byte| *byte == 0x42));
}

#[cfg(unix)]
fn native_locked_identity(cert: &[u8], key: &[u8]) -> PreloadedServerIdentity {
    let mapped = MappedKeyMaterial::new(Zeroizing::new(key.to_vec()))
        .expect("allocate page-exclusive native key mapping");
    assert_eq!(mapped.status(), TlsKeyLockStatus::Locked);
    PreloadedServerIdentity {
        cert_pem: cert.to_vec(),
        key_pem: LockedKeyMaterial {
            status: mapped.status(),
            storage: KeyMaterialStorage::Mapped(mapped),
        },
    }
}

#[cfg(unix)]
#[test]
#[ignore = "requires a native Unix mlock budget and runs in dedicated CI steps"]
fn native_rejected_preload_values_release_only_their_own_key_mapping() {
    let _ = take_key_unlock_observations();
    let slot = OnceLock::new();
    let accepted = native_locked_identity(b"accepted-cert", b"accepted-key");
    assert!(matches!(
        publish_preloaded_identity(&slot, accepted),
        Ok(TlsIdentityPreloadStatus::Loaded { key_lock: TlsKeyLockStatus::Locked })
    ));

    let duplicate = native_locked_identity(b"accepted-cert", b"accepted-key");
    assert_eq!(
        publish_preloaded_identity(&slot, duplicate),
        Ok(TlsIdentityPreloadStatus::AlreadyLoaded)
    );
    let conflict = native_locked_identity(b"conflict-cert", b"conflict-key");
    assert!(publish_preloaded_identity(&slot, conflict).is_err());

    let accepted_bytes =
        slot.get().expect("accepted identity remains published").key_pem.as_slice();
    assert_eq!(accepted_bytes, b"accepted-key");
    assert_eq!(take_key_unlock_observations(), vec![(true, true), (true, true)]);

    drop(slot);
    assert_eq!(take_key_unlock_observations(), vec![(true, true)]);
}

struct ZeroizeDropProbe {
    was_zeroized: Arc<AtomicBool>,
}

impl Zeroize for ZeroizeDropProbe {
    fn zeroize(&mut self) {
        self.was_zeroized.store(true, Ordering::Release);
    }
}

impl Drop for ZeroizeDropProbe {
    fn drop(&mut self) {
        assert!(
            self.was_zeroized.load(Ordering::Acquire),
            "Zeroizing must erase the sensitive owner before its inner value drops"
        );
    }
}

#[test]
fn sensitive_keying_material_owner_zeroizes_before_drop() {
    let output: SensitiveKeyingMaterial = SensitiveKeyingMaterial::new(vec![0xA5; 32]);
    assert_eq!(output.len(), 32);

    let was_zeroized = Arc::new(AtomicBool::new(false));
    {
        let _owner = Zeroizing::new(ZeroizeDropProbe { was_zeroized: was_zeroized.clone() });
    }
    assert!(was_zeroized.load(Ordering::Acquire));
}

fn client_hello_cipher_suites(frame: &[u8]) -> Vec<u16> {
    assert!(frame.len() >= 4, "ClientHello handshake header is truncated");
    assert_eq!(frame[0], 0x01, "expected a ClientHello handshake");
    let body_len = usize::try_from(u32::from_be_bytes([0, frame[1], frame[2], frame[3]]))
        .expect("ClientHello body length");
    assert!(frame.len() >= 4 + body_len, "ClientHello body is truncated");
    let body = &frame[4..4 + body_len];
    assert!(body.len() >= 35, "ClientHello body lacks version/random/session ID");
    let session_id_len = usize::from(body[34]);
    let suites_len_offset = 35 + session_id_len;
    assert!(body.len() >= suites_len_offset + 2, "cipher-suite length is truncated");
    let suites_len =
        usize::from(u16::from_be_bytes([body[suites_len_offset], body[suites_len_offset + 1]]));
    let suites_start = suites_len_offset + 2;
    assert_eq!(suites_len % 2, 0, "cipher-suite vector has an odd length");
    assert!(body.len() >= suites_start + suites_len, "cipher-suite vector is truncated");
    body[suites_start..suites_start + suites_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| u16::from_be_bytes(*bytes))
        .collect()
}

fn client_hello_extensions(frame: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let body_len = usize::try_from(u32::from_be_bytes([0, frame[1], frame[2], frame[3]]))
        .expect("ClientHello body length");
    let body = &frame[4..4 + body_len];
    let session_id_end = 35 + usize::from(body[34]);
    let suites_len =
        usize::from(u16::from_be_bytes([body[session_id_end], body[session_id_end + 1]]));
    let suites_end = session_id_end + 2 + suites_len;
    let compression_end = suites_end + 1 + usize::from(body[suites_end]);
    let extensions_len =
        usize::from(u16::from_be_bytes([body[compression_end], body[compression_end + 1]]));
    let mut offset = compression_end + 2;
    let extensions_end = offset + extensions_len;
    assert!(extensions_end <= body.len(), "ClientHello extensions are truncated");

    let mut extensions = Vec::new();
    while offset < extensions_end {
        assert!(offset + 4 <= extensions_end, "ClientHello extension header is truncated");
        let extension_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let extension_len = usize::from(u16::from_be_bytes([body[offset + 2], body[offset + 3]]));
        offset += 4;
        let extension_end = offset + extension_len;
        assert!(extension_end <= extensions_end, "ClientHello extension body is truncated");
        extensions.push((extension_type, body[offset..extension_end].to_vec()));
        offset = extension_end;
    }
    extensions
}

fn client_hello_extension(extensions: &[(u16, Vec<u8>)], extension_type: u16) -> &[u8] {
    extensions
        .iter()
        .find_map(|(kind, data)| (*kind == extension_type).then_some(data.as_slice()))
        .expect("required ClientHello extension")
}

fn client_hello_sni(extension: &[u8]) -> String {
    assert!(extension.len() >= 5, "SNI extension is truncated");
    assert_eq!(extension[2], 0, "first SNI entry must be a DNS hostname");
    let name_len = usize::from(u16::from_be_bytes([extension[3], extension[4]]));
    String::from_utf8(extension[5..5 + name_len].to_vec()).expect("SNI hostname is UTF-8")
}

fn client_hello_alpn(extension: &[u8]) -> Vec<String> {
    let mut offset = 2usize;
    let mut protocols = Vec::new();
    while offset < extension.len() {
        let protocol_len = usize::from(extension[offset]);
        offset += 1;
        let protocol_end = offset + protocol_len;
        protocols.push(
            String::from_utf8(extension[offset..protocol_end].to_vec())
                .expect("ALPN protocol is UTF-8"),
        );
        offset = protocol_end;
    }
    protocols
}

fn client_hello_supported_versions(extension: &[u8]) -> Vec<u16> {
    extension[1..1 + usize::from(extension[0])]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|version| u16::from_be_bytes(*version))
        .collect()
}

fn client_hello_key_share_groups(extension: &[u8]) -> Vec<u16> {
    let mut offset = 2usize;
    let mut groups = Vec::new();
    while offset < extension.len() {
        let group = u16::from_be_bytes([extension[offset], extension[offset + 1]]);
        let key_len =
            usize::from(u16::from_be_bytes([extension[offset + 2], extension[offset + 3]]));
        groups.push(group);
        offset += 4 + key_len;
    }
    groups
}

#[test]
fn v2_provider_carries_version_information_transport_parameter() {
    let information = VersionInformation {
        chosen: PROTOCOL_VERSION_V2,
        available: vec![PROTOCOL_VERSION_V2, PROTOCOL_VERSION],
    }
    .encode_parameter()
    .unwrap();
    let provider = create_provider_for_version(false, false, PROTOCOL_VERSION_V2, &information)
        .expect("create v2 provider");
    // version_information sits inside the persona fixture block (position
    // follows the engine's captured order), no longer appended at the end.
    let params = provider.get_quic_transport_params();
    assert!(
        params.windows(information.len()).any(|window| window == information.as_slice()),
        "encoded version_information parameter must appear in the TP block"
    );
}

#[test]
fn every_supported_persona_controls_the_real_rustls_client_hello_order() {
    let mut provider =
        RustlsProvider::new(false, false, PROTOCOL_VERSION, &[]).expect("client provider");

    for mut profile in [
        TlsProfile::chrome_130(),
        TlsProfile::firefox_133(),
        TlsProfile::safari_18(),
        TlsProfile::edge_130(),
        TlsProfile::opera_115(),
        TlsProfile::brave_1_73(),
    ] {
        // This test owns cipher-suite policy only. Cosmetic profile timing
        // is covered by profile_delay_tests and must not gate ClientHello
        // inspection on an immediate frame.
        profile.timing_jitter = None;
        provider.configure(&profile).expect("configure profile");
        let (_, frame) = provider
            .next_crypto_frame(Level::Initial, usize::MAX)
            .expect("next initial frame")
            .expect("initial ClientHello");
        let suites = client_hello_cipher_suites(&frame);
        assert!(
            !suites.iter().any(|suite| matches!(*suite, 0x1303 | 0xCCA8 | 0xCCA9)),
            "real rustls ClientHello for {} contains ChaCha: {:?}",
            profile.name,
            suites
        );
        let expected = profile
            .cipher_suites
            .iter()
            .copied()
            .filter(|suite| matches!(*suite, 0x1301 | 0x1302))
            .collect::<Vec<_>>();
        assert_eq!(suites, expected, "real rustls order must follow {}", profile.name);

        let extensions = client_hello_extensions(&frame);
        let mut extension_types = extensions.iter().map(|(kind, _)| *kind).collect::<Vec<_>>();
        let extension_count = extension_types.len();
        extension_types.sort_unstable();
        extension_types.dedup();
        assert_eq!(extension_types.len(), extension_count, "duplicate real extension");
        assert_eq!(
            client_hello_sni(client_hello_extension(&extensions, 0x0000)),
            DEFAULT_TLS_SNI_HOST
        );
        assert_eq!(
            client_hello_alpn(client_hello_extension(&extensions, 0x0010)),
            profile.alpn_protocols
        );
        assert_eq!(
            client_hello_supported_versions(client_hello_extension(&extensions, 0x002b)),
            vec![0x0304]
        );
        let key_share_groups =
            client_hello_key_share_groups(client_hello_extension(&extensions, 0x0033));
        assert!(!key_share_groups.is_empty(), "real ClientHello has no key share");
        assert!(
            key_share_groups.iter().any(|group| profile.groups.contains(group)),
            "real ClientHello key shares do not overlap {}",
            profile.name
        );
    }
}

#[test]
fn rustls_startup_validation_builds_every_persona_hello() {
    for profile in [
        TlsProfile::chrome_130(),
        TlsProfile::firefox_133(),
        TlsProfile::safari_18(),
        TlsProfile::edge_130(),
        TlsProfile::opera_115(),
        TlsProfile::brave_1_73(),
    ] {
        let len = RustlsProvider::client_hello_len_for_persona(&profile)
            .unwrap_or_else(|error| panic!("{}: {error}", profile.name));
        assert!(len > 100, "{} ClientHello length {len}", profile.name);
    }
}

fn provider_with_early_data(is_server: bool, early_data: bool) -> RustlsProvider {
    let environment = crate::env_utils::EnvSnapshot::capture();
    let clock = crate::time_source::ProtocolClock::default();
    let connection_ids = if is_server {
        qf_stealth::transport_params::HandshakeConnectionIds::server(&[], &[], None)
    } else {
        qf_stealth::transport_params::HandshakeConnectionIds::client(&[])
    };
    RustlsProvider::new_with_ca_with_snapshot_and_clock_and_max_udp_payload(
        is_server,
        false,
        PROTOCOL_VERSION,
        &[],
        None,
        &environment,
        &clock,
        rustls_provider::DEFAULT_MAX_UDP_PAYLOAD_SIZE,
        &connection_ids,
        None,
        early_data,
    )
    .expect("provider construction")
}

#[test]
fn real_provider_requires_0rtt_opt_in_before_connection_construction() {
    let mut client = provider_with_early_data(false, false);
    assert!(client.enable_0rtt().is_err());
    assert!(client.get_0rtt_keys().is_none());

    let mut profile = TlsProfile::chrome_130();
    profile.timing_jitter = None;
    profile.enable_0rtt = true;
    let error = client.configure(&profile).expect_err("profile cannot enable early data late");
    assert!(error.to_string().contains("when constructing the rustls provider"));

    let mut opted_in = provider_with_early_data(false, true);
    opted_in.enable_0rtt().expect("constructor opted into early data");
    opted_in.configure(&profile).expect("profile preserves constructor opt-in");
    assert!(opted_in.get_0rtt_keys().is_none(), "fresh client has no resumption ticket");

    let defaults = [
        TlsProfile::chrome_130(),
        TlsProfile::firefox_133(),
        TlsProfile::safari_18(),
        TlsProfile::edge_130(),
        TlsProfile::opera_115(),
        TlsProfile::brave_1_73(),
    ];
    assert!(defaults.iter().all(|profile| !profile.enable_0rtt));
}

#[test]
fn zero_rtt_installer_rejects_incomplete_direction_without_partial_state() {
    let keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let result = crate::qftls::QuicTlsKeyInstaller::install_zero_rtt_keys(
        &keys,
        crate::qftls::QuicTlsZeroRttKeys {
            seal: None,
            open: None,
            hp_seal: None,
            hp_open: None,
            standard_cipher_suite: StandardCipherSuite::Aes128GcmSha256,
        },
    );

    assert!(result.is_err());
    assert_eq!(
        keys.read().packet_protection_snapshot().zero_rtt.packet_aead_owner,
        PacketProtectionOwner::Disabled
    );
}

#[test]
fn rustls_client_hello_uses_profile_order_and_rejects_empty_overlap() {
    let mut provider =
        RustlsProvider::new(false, false, PROTOCOL_VERSION, &[]).expect("client provider");
    let mut reverse = TlsProfile::chrome_130();
    reverse.timing_jitter = None;
    reverse.cipher_suites = vec![0x1302, 0x1301, 0x1302, 0xc02f];
    provider.configure(&reverse).expect("reverse suite profile");
    let (_, frame) = provider
        .next_crypto_frame(Level::Initial, usize::MAX)
        .expect("next initial frame")
        .expect("initial ClientHello");
    assert_eq!(client_hello_cipher_suites(&frame), vec![0x1302, 0x1301]);

    let mut unsupported = TlsProfile::chrome_130();
    unsupported.cipher_suites = vec![0x1303, 0xc02f, 0xdead];
    let error = provider.configure(&unsupported).expect_err("empty overlap must fail closed");
    assert!(error.to_string().contains("no supported TLS 1.3 AES-GCM cipher suite"));
}

fn transfer_tls_crypto(
    source: &mut RustlsProvider,
    destination: &mut RustlsProvider,
) -> Result<usize, ConnectionError> {
    let mut transferred = 0usize;
    for level in [Level::Initial, Level::Handshake, Level::Application] {
        while let Some((_offset, bytes)) = source.next_crypto_frame(level, usize::MAX)? {
            transferred = transferred.saturating_add(bytes.len());
            destination.provide_quic_data(level, &bytes)?;
        }
    }
    Ok(transferred)
}

fn drive_provider_handshake(
    client: &mut RustlsProvider,
    server: &mut RustlsProvider,
    client_keys: &parking_lot::RwLock<crate::transport::packet::CryptoContext>,
    server_keys: &parking_lot::RwLock<crate::transport::packet::CryptoContext>,
) {
    for _ in 0..64 {
        client.poll_secrets_and_install(client_keys).expect("poll client keys");
        server.poll_secrets_and_install(server_keys).expect("poll server keys");
        let client_bytes = transfer_tls_crypto(client, server).expect("client TLS flight");
        server.poll_secrets_and_install(server_keys).expect("install server keys");
        let server_bytes = transfer_tls_crypto(server, client).expect("server TLS flight");
        client.poll_secrets_and_install(client_keys).expect("install client keys");
        server.poll_secrets_and_install(server_keys).expect("refresh server keys");
        if client.handshake_complete() && server.handshake_complete() {
            return;
        }
        assert_ne!(client_bytes + server_bytes, 0, "TLS handshake stalled");
    }
    panic!("TLS handshake did not complete within the bounded pump");
}

#[test]
fn reordered_crypto_reassembly_completes_real_rustls_handshake() {
    let mut client = RustlsProvider::new(false, false, PROTOCOL_VERSION, &[]).expect("client");
    let mut server = RustlsProvider::new(true, false, PROTOCOL_VERSION, &[]).expect("server");
    let client_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let server_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let (offset, hello) = client
        .next_crypto_frame(Level::Initial, usize::MAX)
        .expect("take ClientHello")
        .expect("ClientHello available");
    assert_eq!(offset, 0);
    assert!(hello.len() >= 3 && hello.len() <= 65_536);

    let first_end = hello.len() / 3;
    let second_end = hello.len() * 2 / 3;
    let mut reassembly = crate::transport::packet::CryptoStream::new();
    reassembly
        .recv(first_end as u64, hello[first_end..second_end].to_vec())
        .expect("admit middle fragment");
    reassembly.recv(second_end as u64, hello[second_end..].to_vec()).expect("admit tail fragment");
    assert!(!reassembly.has_data());
    reassembly.recv(0, hello[..first_end].to_vec()).expect("admit missing prefix");
    let mut chunk = [0u8; 128];
    while reassembly.has_data() {
        let length = reassembly.read(&mut chunk);
        assert!(length > 0);
        server
            .provide_quic_data(Level::Initial, &chunk[..length])
            .expect("feed reordered TLS bytes");
    }
    server.poll_secrets_and_install(&server_keys).expect("poll server flight");
    while let Some((_offset, bytes)) =
        server.next_crypto_frame(Level::Initial, usize::MAX).expect("server Initial flight")
    {
        client.provide_quic_data(Level::Initial, &bytes).expect("feed server Initial");
    }
    let (handshake_offset, handshake) = server
        .next_crypto_frame(Level::Handshake, usize::MAX)
        .expect("server Handshake flight")
        .expect("server Handshake available");
    assert_eq!(handshake_offset, 0);
    assert!(handshake.len() >= 3);
    let first_end = handshake.len() / 3;
    let second_end = handshake.len() * 2 / 3;
    let mut handshake_reassembly = crate::transport::packet::CryptoStream::new();
    handshake_reassembly
        .recv(first_end as u64, handshake[first_end..second_end].to_vec())
        .expect("admit middle Handshake fragment");
    handshake_reassembly
        .recv(second_end as u64, handshake[second_end..].to_vec())
        .expect("admit tail Handshake fragment");
    assert!(!handshake_reassembly.has_data());
    handshake_reassembly.recv(0, handshake[..first_end].to_vec()).expect("admit Handshake prefix");
    while handshake_reassembly.has_data() {
        let length = handshake_reassembly.read(&mut chunk);
        assert!(length > 0);
        client
            .provide_quic_data(Level::Handshake, &chunk[..length])
            .expect("feed reordered Handshake bytes");
    }
    drive_provider_handshake(&mut client, &mut server, &client_keys, &server_keys);
    assert!(client.handshake_complete());
    assert!(server.handshake_complete());
}

fn seed_early_data_ticket(profile: &TlsProfile) {
    let mut client = provider_with_early_data(false, true);
    let mut server = provider_with_early_data(true, true);
    let client_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let server_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    client.configure(profile).expect("configure ticket-issuing client");
    client.poll_secrets_and_install(&client_keys).expect("poll fresh client");
    assert!(client_keys.read().seal_0rtt.is_none(), "fresh client has no early key");
    drive_provider_handshake(&mut client, &mut server, &client_keys, &server_keys);
    assert!(!client.handshake_resumed());
    assert!(!server.handshake_resumed());
}

fn assert_live_rustls_handshake(mut profile: TlsProfile, expected_suite: StandardCipherSuite) {
    use crate::crypto::aead::{AeadOpen, AeadSeal};
    use crate::qftls::rustls_provider::{take_standard_packet_operations, StandardPacketOperation};

    let _ = take_standard_packet_operations();
    let mut client =
        RustlsProvider::new(false, false, PROTOCOL_VERSION, &[]).expect("client provider");
    let mut server =
        RustlsProvider::new(true, false, PROTOCOL_VERSION, &[]).expect("server provider");
    let client_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let server_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());

    profile.timing_jitter = None;
    profile.sni = Some("localhost".to_string());
    profile.enable_0rtt = false;
    profile.cipher_suites = vec![expected_suite.tls_id()];
    client.configure(&profile).expect("configure client profile");

    for _ in 0..64 {
        client.poll_secrets_and_install(&client_keys).expect("poll client keys");
        server.poll_secrets_and_install(&server_keys).expect("poll server keys");
        let client_bytes = transfer_tls_crypto(&mut client, &mut server).expect("client flight");
        let server_bytes = transfer_tls_crypto(&mut server, &mut client).expect("server flight");
        client.poll_secrets_and_install(&client_keys).expect("install client keys");
        server.poll_secrets_and_install(&server_keys).expect("install server keys");
        if client.handshake_complete() && server.handshake_complete() {
            break;
        }
        assert_ne!(
            client_bytes + server_bytes,
            0,
            "live handshake stalled before both endpoints completed"
        );
    }

    assert!(client.handshake_complete());
    assert!(server.handshake_complete());
    for snapshot in [
        client_keys.read().packet_protection_snapshot(),
        server_keys.read().packet_protection_snapshot(),
    ] {
        assert_eq!(snapshot.negotiated_tls_cipher_suite, Some(expected_suite));
        assert_eq!(snapshot.handshake.packet_aead_owner, PacketProtectionOwner::RustlsStandard);
        assert_eq!(
            snapshot.handshake.header_protection_owner,
            PacketProtectionOwner::RustlsStandard
        );
        assert_eq!(snapshot.one_rtt.packet_aead_owner, PacketProtectionOwner::RustlsStandard);
        assert_eq!(snapshot.one_rtt.header_protection_owner, PacketProtectionOwner::RustlsStandard);
        assert_eq!(snapshot.zero_rtt.packet_aead_owner, PacketProtectionOwner::Disabled);
    }

    let client_seal = client_keys.read().seal_1rtt.clone().expect("client rustls seal owner");
    let server_open =
        server_keys.read().read_1rtt.clone().expect("server rustls open owner").current;
    let plaintext = b"runtime-owner-proof";
    let mut packet = vec![0u8; plaintext.len() + 16];
    packet[..plaintext.len()].copy_from_slice(plaintext);
    let sealed = client_seal
        .seal_with_u64_counter(7, b"authenticated-header", &mut packet, plaintext.len(), None)
        .expect("seal with installed rustls key");
    assert_eq!(sealed, packet.len());
    let opened = server_open
        .open_with_u64_counter(7, b"authenticated-header", &mut packet)
        .expect("open with installed rustls key");
    assert_eq!(&packet[..opened], plaintext);

    client.key_update_write(&client_keys).expect("client rustls write-key update");
    server.prepare_next_read_key(&server_keys).expect("server rustls next read key");
    assert!(server_keys.write().follow_read_key_phase(8, true).expect("follow the update"));
    let client_seal = client_keys.read().seal_1rtt.clone().expect("updated client seal owner");
    let server_open =
        server_keys.read().read_1rtt.clone().expect("updated server open owner").current;
    packet[..plaintext.len()].copy_from_slice(plaintext);
    client_seal
        .seal_with_u64_counter(8, b"authenticated-header", &mut packet, plaintext.len(), None)
        .expect("seal with updated rustls key");
    let opened = server_open
        .open_with_u64_counter(8, b"authenticated-header", &mut packet)
        .expect("open with updated rustls key");
    assert_eq!(&packet[..opened], plaintext);
    assert_eq!(
        client_keys.read().packet_protection_snapshot().one_rtt.packet_aead_owner,
        PacketProtectionOwner::RustlsStandard
    );
    assert_eq!(
        take_standard_packet_operations(),
        vec![
            StandardPacketOperation::Seal,
            StandardPacketOperation::Open,
            StandardPacketOperation::Seal,
            StandardPacketOperation::Open,
        ]
    );
}

#[test]
fn every_supported_persona_completes_real_standard_suite_handshakes() {
    for profile in [
        TlsProfile::chrome_130(),
        TlsProfile::firefox_133(),
        TlsProfile::safari_18(),
        TlsProfile::edge_130(),
        TlsProfile::opera_115(),
        TlsProfile::brave_1_73(),
    ] {
        for suite in [StandardCipherSuite::Aes128GcmSha256, StandardCipherSuite::Aes256GcmSha384] {
            assert_live_rustls_handshake(profile.clone(), suite);
        }
    }
}

#[test]
fn rustls_ticket_resumption_is_reported_without_0rtt_keys() {
    static TEST_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let sni = format!(
        "resumption-{}-{}.example",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let mut profile = TlsProfile::chrome_130();
    profile.timing_jitter = None;
    profile.sni = Some(sni);
    profile.cipher_suites = vec![StandardCipherSuite::Aes128GcmSha256.tls_id()];
    profile.enable_0rtt = false;

    let mut first_client =
        RustlsProvider::new(false, false, PROTOCOL_VERSION, &[]).expect("first client provider");
    let mut first_server =
        RustlsProvider::new(true, false, PROTOCOL_VERSION, &[]).expect("first server provider");
    let first_client_keys =
        parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let first_server_keys =
        parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    first_client.configure(&profile).expect("configure first client");

    for _ in 0..64 {
        first_client.poll_secrets_and_install(&first_client_keys).expect("poll first client keys");
        first_server.poll_secrets_and_install(&first_server_keys).expect("poll first server keys");
        let transferred = transfer_tls_crypto(&mut first_client, &mut first_server)
            .expect("first client flight")
            + transfer_tls_crypto(&mut first_server, &mut first_client)
                .expect("first server flight");
        first_client
            .poll_secrets_and_install(&first_client_keys)
            .expect("install first client keys");
        first_server
            .poll_secrets_and_install(&first_server_keys)
            .expect("install first server keys");
        if first_client.handshake_complete() && first_server.handshake_complete() {
            break;
        }
        assert_ne!(transferred, 0, "first resumption baseline handshake stalled");
    }
    assert!(first_client.handshake_complete() && first_server.handshake_complete());
    assert!(!first_client.handshake_resumed());
    assert!(!first_server.handshake_resumed());

    let mut resumed_client =
        RustlsProvider::new(false, false, PROTOCOL_VERSION, &[]).expect("resumed client provider");
    let mut resumed_server =
        RustlsProvider::new(true, false, PROTOCOL_VERSION, &[]).expect("resumed server provider");
    let resumed_client_keys =
        parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let resumed_server_keys =
        parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    resumed_client.configure(&profile).expect("configure resumed client");

    for _ in 0..64 {
        resumed_client
            .poll_secrets_and_install(&resumed_client_keys)
            .expect("poll resumed client keys");
        resumed_server
            .poll_secrets_and_install(&resumed_server_keys)
            .expect("poll resumed server keys");
        let transferred = transfer_tls_crypto(&mut resumed_client, &mut resumed_server)
            .expect("resumed client flight")
            + transfer_tls_crypto(&mut resumed_server, &mut resumed_client)
                .expect("resumed server flight");
        resumed_client
            .poll_secrets_and_install(&resumed_client_keys)
            .expect("install resumed client keys");
        resumed_server
            .poll_secrets_and_install(&resumed_server_keys)
            .expect("install resumed server keys");
        if resumed_client.handshake_complete() && resumed_server.handshake_complete() {
            break;
        }
        assert_ne!(transferred, 0, "TLS ticket resumption handshake stalled");
    }

    assert!(resumed_client.handshake_complete() && resumed_server.handshake_complete());
    assert!(resumed_client.handshake_resumed(), "client must report TLS 1.3 resumption");
    assert!(resumed_server.handshake_resumed(), "server must report TLS 1.3 resumption");
    assert!(resumed_client.get_0rtt_keys().is_none());
    assert!(resumed_server.get_0rtt_keys().is_none());
    assert!(resumed_client.session_ticket().is_none());
    assert!(resumed_server.session_ticket().is_none());
    for snapshot in [
        resumed_client_keys.read().packet_protection_snapshot(),
        resumed_server_keys.read().packet_protection_snapshot(),
    ] {
        assert_eq!(
            snapshot.negotiated_tls_cipher_suite,
            Some(StandardCipherSuite::Aes128GcmSha256)
        );
        assert_eq!(snapshot.zero_rtt.packet_aead_owner, PacketProtectionOwner::Disabled);
        assert_eq!(snapshot.one_rtt.packet_aead_owner, PacketProtectionOwner::RustlsStandard);
        assert_eq!(snapshot.one_rtt.header_protection_owner, PacketProtectionOwner::RustlsStandard);
    }
}

#[test]
fn resumed_quic_parameters_replace_cached_connection_ids() {
    use qf_stealth::transport_params::HandshakeConnectionIds;

    static TEST_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let mut profile = TlsProfile::chrome_130();
    profile.timing_jitter = None;
    profile.sni = Some(format!(
        "cid-resumption-{}-{}.example",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let environment = crate::env_utils::EnvSnapshot::capture();
    let clock = crate::time_source::ProtocolClock::default();
    let provider = |is_server, ids: HandshakeConnectionIds| {
        RustlsProvider::new_with_ca_with_snapshot_and_clock_and_max_udp_payload(
            is_server,
            false,
            PROTOCOL_VERSION,
            &[],
            None,
            &environment,
            &clock,
            1350,
            &ids,
            None,
            false,
        )
        .expect("CID resumption provider")
    };
    let mut first_client = provider(false, HandshakeConnectionIds::client(b"client-first"));
    let mut first_server =
        provider(true, HandshakeConnectionIds::server(b"server-first", b"original-first", None));
    first_client.configure(&profile).expect("first client profile");
    let first_parameters = first_server.get_quic_transport_params();
    let first_client_keys =
        parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let first_server_keys =
        parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    drive_provider_handshake(
        &mut first_client,
        &mut first_server,
        &first_client_keys,
        &first_server_keys,
    );

    let mut resumed_client = provider(false, HandshakeConnectionIds::client(b"client-second"));
    let mut resumed_server =
        provider(true, HandshakeConnectionIds::server(b"server-second", b"original-second", None));
    resumed_client.configure(&profile).expect("resumed client profile");
    let current_parameters = resumed_server.get_quic_transport_params();
    let resumed_client_keys =
        parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let resumed_server_keys =
        parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    resumed_client
        .poll_secrets_and_install(&resumed_client_keys)
        .expect("poll cached resumption parameters");
    assert!(!resumed_client.handshake_complete());
    assert_eq!(resumed_client.peer_quic_transport_params(), Some(first_parameters));
    assert_ne!(resumed_client.peer_quic_transport_params(), Some(current_parameters.clone()));

    drive_provider_handshake(
        &mut resumed_client,
        &mut resumed_server,
        &resumed_client_keys,
        &resumed_server_keys,
    );
    assert!(resumed_client.handshake_resumed());
    assert_eq!(resumed_client.peer_quic_transport_params(), Some(current_parameters));
}

#[test]
fn rustls_quic_0rtt_resumption_installs_directional_standard_keys() {
    use crate::crypto::aead::{AeadOpen, AeadSeal};

    static TEST_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let sni = format!(
        "early-data-{}-{}.example",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let mut profile = TlsProfile::chrome_130();
    profile.timing_jitter = None;
    profile.sni = Some(sni);
    profile.cipher_suites = vec![StandardCipherSuite::Aes128GcmSha256.tls_id()];
    profile.enable_0rtt = true;
    seed_early_data_ticket(&profile);

    let mut client = provider_with_early_data(false, true);
    let mut server = provider_with_early_data(true, true);
    let client_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let server_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    client.configure(&profile).expect("configure resumed client");
    client.poll_secrets_and_install(&client_keys).expect("install client early keys");

    {
        let client_crypto = client_keys.read();
        assert!(client_crypto.seal_0rtt.is_some());
        assert!(client_crypto.open_0rtt.is_none());
        assert!(client_crypto.hp_0rtt.is_some());
        assert!(client_crypto.hp_0rtt_open.is_none());
        let snapshot = client_crypto.packet_protection_snapshot();
        assert_eq!(snapshot.zero_rtt.packet_aead_owner, PacketProtectionOwner::RustlsStandard);
        assert_eq!(
            snapshot.zero_rtt.standard_cipher_suite,
            Some(StandardCipherSuite::Aes128GcmSha256)
        );
    }
    assert!(server_keys.read().open_0rtt.is_none());

    let client_flight =
        transfer_tls_crypto(&mut client, &mut server).expect("resumed ClientHello flight");
    assert!(client_flight > 0);
    server
        .poll_secrets_and_install(&server_keys)
        .expect("install server early opener after ClientHello");
    assert!(server.reject_early_data().is_err(), "accepted early keys cannot be revoked late");
    assert!(server_keys.read().open_0rtt.is_some());
    assert!(!client.handshake_complete());
    assert!(!server.handshake_complete());
    let plaintext = b"replay-safe-control";
    let aad = b"zero-rtt-header";
    let mut packet = vec![0u8; plaintext.len() + 16];
    packet[..plaintext.len()].copy_from_slice(plaintext);
    {
        let client_crypto = client_keys.read();
        client_crypto
            .seal_0rtt
            .as_ref()
            .expect("client early sealer before server response")
            .seal_with_u64_counter(3, aad, &mut packet, plaintext.len(), None)
            .expect("seal resumed early data before the server response");
    }
    {
        let server_crypto = server_keys.read();
        let opened = server_crypto
            .open_0rtt
            .as_ref()
            .expect("server early opener after ClientHello")
            .open_with_u64_counter(3, aad, &mut packet)
            .expect("open resumed early data before handshake completion");
        assert_eq!(&packet[..opened], plaintext);
    }

    drive_provider_handshake(&mut client, &mut server, &client_keys, &server_keys);
    assert!(client.handshake_resumed());
    assert!(server.handshake_resumed());
    assert_eq!(client.early_data_accepted(), Some(true));
    assert!(client.get_0rtt_keys().is_none());
    assert!(server.get_0rtt_keys().is_none());

    let server_snapshot = server_keys.read().packet_protection_snapshot();
    assert_eq!(server_snapshot.zero_rtt.packet_aead_owner, PacketProtectionOwner::RustlsStandard);
    assert_eq!(
        server_snapshot.zero_rtt.standard_cipher_suite,
        Some(StandardCipherSuite::Aes128GcmSha256)
    );
    {
        let server_crypto = server_keys.read();
        assert!(server_crypto.seal_0rtt.is_none());
        assert!(server_crypto.open_0rtt.is_some());
        assert!(server_crypto.hp_0rtt.is_none());
        assert!(server_crypto.hp_0rtt_open.is_some());
    }

    crate::qftls::QuicTlsKeyInstaller::clear_handshake_and_one_rtt_keys(&client_keys);
    assert_eq!(
        client_keys.read().packet_protection_snapshot().zero_rtt.packet_aead_owner,
        PacketProtectionOwner::Disabled
    );
}

#[test]
fn rustls_server_rejection_reports_client_1rtt_fallback() {
    static TEST_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let sni = format!(
        "early-reject-{}-{}.example",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let mut profile = TlsProfile::chrome_130();
    profile.timing_jitter = None;
    profile.sni = Some(sni);
    profile.cipher_suites = vec![StandardCipherSuite::Aes128GcmSha256.tls_id()];
    profile.enable_0rtt = true;
    seed_early_data_ticket(&profile);

    let mut client = provider_with_early_data(false, true);
    let mut server = provider_with_early_data(true, true);
    let client_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    let server_keys = parking_lot::RwLock::new(crate::transport::packet::CryptoContext::default());
    client.configure(&profile).expect("configure resumed client");
    client.poll_secrets_and_install(&client_keys).expect("install client early keys");
    assert!(client_keys.read().seal_0rtt.is_some());
    server.reject_early_data().expect("reject before ClientHello processing");

    drive_provider_handshake(&mut client, &mut server, &client_keys, &server_keys);
    assert!(client.handshake_resumed());
    assert!(server.handshake_resumed());
    assert_eq!(client.early_data_accepted(), Some(false));
    assert!(server_keys.read().open_0rtt.is_none());
}

#[test]
fn profile_chlo_extension_order_keeps_psk_last_when_present() {
    let profiles = [
        TlsProfile::chrome_130(),
        TlsProfile::firefox_133(),
        TlsProfile::safari_18(),
        TlsProfile::edge_130(),
    ];
    for p in profiles {
        let psk_idx = p.extension_order.iter().position(|e| *e == 0x0029);
        if let Some(idx) = psk_idx {
            assert_eq!(
                idx,
                p.extension_order.len() - 1,
                "pre_shared_key extension must remain last for {}",
                p.name
            );
        }
    }
}

#[test]
fn chrome_extension_order_matches_wire_capture() {
    let profile = TlsProfile::chrome_130();
    // First of eight captures of Chrome 159: ALPS, groups, versions, sig_algs, SNI, ECH,
    // compress_cert, key_share, trust anchors, QTP, psk_modes, ALPN. The browser orders
    // them anew for every connection. Chrome 154 also sent 0x12e0.
    let captured = [
        0x44cdu16, 0x000a, 0x002b, 0x000d, 0x0000, 0xfe0d, 0x001b, 0x0033, 0xca34, 0x0039, 0x002d,
        0x0010,
    ];
    assert_eq!(profile.extension_order, captured);
    let mut unique = profile.extension_order.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), profile.extension_order.len());
}

#[test]
fn tls_provider_defaults_to_rustls_owner() {
    let provider = create_provider(false).unwrap();

    assert!(provider.provider_name().starts_with("rustls"));
}

#[test]
fn test_profile_chrome_has_h3_alpn() {
    let p = TlsProfile::chrome_130();
    assert!(p.alpn_protocols.iter().any(|a| a == "h3"), "Chrome profile must include h3 in ALPN");
}

#[test]
fn test_profile_firefox_has_h3_alpn() {
    let p = TlsProfile::firefox_133();
    assert!(p.alpn_protocols.iter().any(|a| a == "h3"), "Firefox profile must include h3 in ALPN");
}

#[test]
fn test_profile_safari_has_h3_alpn() {
    let p = TlsProfile::safari_18();
    assert!(p.alpn_protocols.iter().any(|a| a == "h3"), "Safari profile must include h3 in ALPN");
}

#[test]
fn test_profile_brave_disables_ech() {
    let p = TlsProfile::brave_1_73();
    assert!(!p.enable_ech, "Brave profile must have ECH disabled");
}

#[test]
fn test_profile_random_produces_valid_profile() {
    // Call random() multiple times to cover different branches
    for _ in 0..20 {
        let p = TlsProfile::random();
        assert!(!p.name.is_empty(), "random profile must have a name");
        // Every engine has a capture since Safari got one, so none lacks its order.
        assert!(!p.extension_order.is_empty(), "no captured extension order for {}", p.name);
        assert!(
            !p.cipher_suites.is_empty(),
            "random profile must have cipher suites for {}",
            p.name
        );
        assert!(
            !p.alpn_protocols.is_empty(),
            "random profile must have ALPN protocols for {}",
            p.name
        );
    }
}

#[test]
fn test_all_browser_profiles_have_cipher_suites() {
    let profiles = [
        TlsProfile::chrome_130(),
        TlsProfile::firefox_133(),
        TlsProfile::safari_18(),
        TlsProfile::edge_130(),
        TlsProfile::opera_115(),
        TlsProfile::brave_1_73(),
    ];
    for p in &profiles {
        assert!(
            !p.cipher_suites.is_empty(),
            "profile {} must have non-empty cipher_suites",
            p.name
        );
        // All TLS 1.3 profiles should contain at least one TLS 1.3 cipher
        assert!(
            p.cipher_suites.iter().any(|cs| *cs == 0x1301 || *cs == 0x1302),
            "profile {} must contain at least one TLS 1.3 AES-GCM cipher suite",
            p.name
        );
    }
}

mod ech_tests {
    //! TODO-1064: ECH only rides the shared outer hop. These tests build real
    //! rustls QUIC client connections with a DNS-sourced ECHConfigList and
    //! inspect the emitted ClientHello on the wire. The HPKE suites come from
    //! qf-hpke (hpke-rs rustcrypto backend) - no aws-lc-sys needed.

    use super::*;

    /// Wire-format ECHConfigList (draft-ietf-tls-esni-18 §4): one config with
    /// DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256/AES-128-GCM - a suite qf-hpke
    /// ships in `ALL_SUPPORTED_SUITES`.
    fn fixture_ech_config_list() -> Vec<u8> {
        fixture_ech_config_list_with_key(&[0x42u8; 32])
    }

    /// Same list, but carrying a real X25519 public key so the matching
    /// private key can decrypt what the client seals (end-to-end proof).
    fn fixture_ech_config_list_with_key(public_key: &[u8]) -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(1u8); // key_config.config_id
        contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM X25519
        contents.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
        contents.extend_from_slice(public_key);
        contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites length
        contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
        contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
        contents.push(0u8); // maximum_name_length
        contents.push(11u8); // public_name: u8 length prefix
        contents.extend_from_slice(b"example.com");
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions
        let mut config = Vec::new();
        config.extend_from_slice(&0xfe0du16.to_be_bytes()); // ECHConfig version
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend_from_slice(&contents);
        let mut list = Vec::new();
        list.extend_from_slice(&(config.len() as u16).to_be_bytes());
        list.extend_from_slice(&config);
        list
    }

    fn client_provider(ech_config_list: Option<&[u8]>) -> RustlsProvider {
        let environment = crate::env_utils::EnvSnapshot::capture();
        let clock = crate::time_source::ProtocolClock::default();
        let scid = [0x42u8; 16];
        RustlsProvider::new_with_ca_with_snapshot_and_clock_and_max_udp_payload(
            false,
            false,
            PROTOCOL_VERSION,
            &[],
            None,
            &environment,
            &clock,
            1350,
            &qf_stealth::transport_params::HandshakeConnectionIds::client(&scid),
            ech_config_list,
            false,
        )
        .expect("client provider")
    }

    fn client_hello_extensions_with(
        provider: &mut RustlsProvider,
        mut profile: TlsProfile,
    ) -> Vec<(u16, Vec<u8>)> {
        profile.timing_jitter = None;
        provider.configure(&profile).expect("configure profile");
        let (_, frame) = provider
            .next_crypto_frame(Level::Initial, usize::MAX)
            .expect("next initial frame")
            .expect("initial ClientHello");
        client_hello_extensions(&frame)
    }

    #[test]
    fn ech_extension_reaches_the_wire_for_ech_persona() {
        let mut provider = client_provider(Some(&fixture_ech_config_list()));
        let extensions = client_hello_extensions_with(&mut provider, TlsProfile::chrome_130());
        assert!(
            extensions.iter().any(|(kind, _)| *kind == 0xfe0d),
            "ECH-enabled persona + DNS ECHConfigList must emit extension 0xfe0d"
        );
        // The outer ClientHello presents the ECH public_name, not the real
        // service SNI - proof rustls actually engaged the ECH path.
        let sni = client_hello_sni(client_hello_extension(&extensions, 0x0000));
        assert_eq!(sni, "example.com");
    }

    /// Full end-to-end proof, not just "extension present": build the
    /// ECHConfigList around a real key pair, then decrypt the emitted wire
    /// payload under the draft-ietf-tls-esni-17 construction with the
    /// matching private key. Recovers the real EncodedClientHelloInner -
    /// which must carry the true service SNI, not the public_name.
    #[test]
    fn ech_payload_decrypts_to_inner_hello_with_real_sni() {
        use rustls::crypto::hpke::{EncapsulatedSecret, Hpke};

        let suite = qf_hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
        let (public_key, secret_key) = suite.generate_key_pair().expect("key pair");
        let list = fixture_ech_config_list_with_key(&public_key.0);

        let mut provider = client_provider(Some(&list));
        let mut profile = TlsProfile::chrome_130();
        profile.timing_jitter = None;
        provider.configure(&profile).expect("configure profile");
        let (_, frame) = provider
            .next_crypto_frame(Level::Initial, usize::MAX)
            .expect("next initial frame")
            .expect("initial ClientHello");

        // Handshake message: type(1) || len(3) || ClientHelloPayload.
        let body_len =
            usize::try_from(u32::from_be_bytes([0, frame[1], frame[2], frame[3]])).unwrap();
        let body = &frame[4..4 + body_len];

        // Locate the encrypted_client_hello extension inside the serialized
        // ClientHelloOuter - its `payload` field is zeroed for the AAD.
        let (enc, payload, payload_field_offset) = ech_outer_fields(body);
        assert_eq!(enc.len(), 32, "X25519 encapsulated secret");

        // ClientHelloOuterAAD: the serialized outer hello with the payload
        // field set to zero bytes of identical length (draft-17 §6.1.3).
        let mut aad = body.to_vec();
        aad[payload_field_offset..payload_field_offset + payload.len()].fill(0);

        // HPKE info: "tls ech" || 0x00 || ECHConfig (draft-17 §6.1).
        // The ECHConfig is the config bytes inside the list - skip the
        // outer u16 list length.
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&list[2..]);

        let plaintext = suite
            .open(&EncapsulatedSecret(enc.to_vec()), &info, &aad, payload, &secret_key)
            .expect("wire ECH payload must decrypt under the advertised key");

        // EncodedClientHelloInner is a serialized inner hello: it begins
        // with legacy_version 0x0303 and carries the real service SNI
        // (DEFAULT_TLS_SNI_HOST) - never the ECH public_name.
        assert_eq!(&plaintext[..2], &[0x03, 0x03], "inner hello legacy_version");
        let inner_sni = b"cdn.cloudflare.com";
        assert!(
            plaintext.windows(inner_sni.len()).any(|window| window == inner_sni),
            "decrypted inner hello must carry the real service SNI"
        );
        assert!(
            !plaintext.windows(b"example.com".len()).any(|window| window == b"example.com"),
            "decrypted inner hello must not leak the public_name"
        );
    }

    /// Parse the encrypted_client_hello extension out of a serialized
    /// ClientHelloPayload, returning (enc, payload, absolute offset of the
    /// payload field inside `body`).
    fn ech_outer_fields(body: &[u8]) -> (Vec<u8>, &[u8], usize) {
        let session_id_end = 35 + usize::from(body[34]);
        let suites_len =
            usize::from(u16::from_be_bytes([body[session_id_end], body[session_id_end + 1]]));
        let suites_end = session_id_end + 2 + suites_len;
        let compression_end = suites_end + 1 + usize::from(body[suites_end]);
        let mut offset = compression_end + 2;
        loop {
            let extension_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let extension_len =
                usize::from(u16::from_be_bytes([body[offset + 2], body[offset + 3]]));
            if extension_type == 0xfe0d {
                let ext = &body[offset + 4..offset + 4 + extension_len];
                // ECHClientHello type(1, outer=0) then EncryptedClientHelloOuter:
                // cipher_suite(4) | config_id(1) | enc<u16+bytes> | payload<u16+bytes>
                assert_eq!(ext[0], 0, "client must offer an outer ECH, not inner");
                let enc_len = usize::from(u16::from_be_bytes([ext[6], ext[7]]));
                let enc = ext[8..8 + enc_len].to_vec();
                let payload_len =
                    usize::from(u16::from_be_bytes([ext[8 + enc_len], ext[9 + enc_len]]));
                let payload_start = 10 + enc_len;
                let payload = &ext[payload_start..payload_start + payload_len];
                return (enc, payload, offset + 4 + payload_start);
            }
            offset += 4 + extension_len;
        }
    }

    /// Our server does not know ECH and answers the outer ClientHello, as one without the key does.
    #[test]
    fn a_refused_key_is_an_error_of_its_own() {
        let mut client = client_provider(Some(&fixture_ech_config_list()));
        let mut profile = TlsProfile::chrome_130();
        profile.timing_jitter = None;
        client.configure(&profile).expect("configure profile");
        let mut server = RustlsProvider::new(true, false, PROTOCOL_VERSION, &[]).expect("server");
        let (_, hello) = client
            .next_crypto_frame(Level::Initial, usize::MAX)
            .expect("ClientHello")
            .expect("frame");
        server.provide_quic_data(Level::Initial, &hello).expect("outer ClientHello");
        let mut outcome = Ok(());
        for level in [Level::Initial, Level::Handshake] {
            while let (Ok(()), Some((_, bytes))) =
                (&outcome, server.next_crypto_frame(level, usize::MAX).expect("server flight"))
            {
                outcome = client.provide_quic_data(level, &bytes);
            }
        }
        assert_eq!(outcome, Err(ConnectionError::EchRejected(None)));
    }

    /// The keys of a refusal have to come back as the list that the next dial takes.
    #[test]
    fn the_keys_of_a_refusal_are_a_complete_list() {
        use rustls::internal::msgs::{codec::Codec, handshake::EchConfigPayload};
        let list = fixture_ech_config_list();
        let keys = Vec::<EchConfigPayload>::read_bytes(&list).expect("list");
        let refusal = rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(keys)),
        );
        let error = super::rustls_provider::handshake_error(refusal);
        assert_eq!(error, ConnectionError::EchRejected(Some(list.clone())));
        assert!(super::rustls_provider::ech_mode_for_config_list(Some(&list)).is_ok());
    }

    #[test]
    fn ech_persona_gate_suppresses_extension() {
        // Brave's captured persona never sends ECH. Even with a DNS record
        // present the ClientHello must stay faithful to the fingerprint.
        let mut provider = client_provider(Some(&fixture_ech_config_list()));
        let extensions = client_hello_extensions_with(&mut provider, TlsProfile::brave_1_73());
        assert!(
            extensions.iter().all(|(kind, _)| *kind != 0xfe0d),
            "ECH-disabled persona must not emit extension 0xfe0d"
        );
    }

    #[test]
    fn no_dns_record_means_no_ech_state() {
        // No `ech` SvcParam → no ECHConfigList → a plain ClientHello. The
        // client must not grease or invent a configuration (TODO-1064).
        let mut provider = client_provider(None);
        let extensions = client_hello_extensions_with(&mut provider, TlsProfile::chrome_130());
        assert!(
            extensions.iter().all(|(kind, _)| *kind != 0xfe0d),
            "absent ECHConfigList must produce a normal ClientHello"
        );
    }

    #[test]
    fn valid_ech_config_list_produces_enable_mode() {
        let list = fixture_ech_config_list();
        let mode = super::rustls_provider::ech_mode_for_config_list(Some(&list))
            .expect("ECHConfigList must parse");
        assert!(matches!(mode, Some(rustls::client::EchMode::Enable(_))));
    }

    #[test]
    fn absent_ech_config_list_produces_no_mode() {
        assert!(super::rustls_provider::ech_mode_for_config_list(None).expect("no ECH").is_none());
    }

    #[test]
    fn invalid_ech_config_list_is_a_dial_error() {
        // Fail-closed: a corrupted or invented list must never silently pass.
        assert!(super::rustls_provider::ech_mode_for_config_list(Some(&[0xde, 0xad])).is_err());
        assert!(super::rustls_provider::ech_mode_for_config_list(Some(&[])).is_err());
    }

    #[test]
    fn unsupported_kem_ech_config_list_is_rejected() {
        // Same wire shape but an unknown KEM: rustls must refuse it - no HPKE
        // suite matches, so the hop would otherwise claim ECH it cannot do.
        let mut list = fixture_ech_config_list();
        // offset: list_len(2) + version(2) + length(2) + config_id(1) → kem_id
        list[7] = 0xff;
        list[8] = 0xff;
        assert!(super::rustls_provider::ech_mode_for_config_list(Some(&list)).is_err());
    }
}
