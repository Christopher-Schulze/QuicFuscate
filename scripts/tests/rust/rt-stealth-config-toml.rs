#![cfg(feature = "rust-tests")]

use quicfuscate::stealth::{BrowserProfile, OsProfile, StealthConfig, WireShape};

#[test]
fn stealth_config_from_toml_overrides_fields() {
    let toml = r#"
[stealth]
initial_browser = "Firefox"
initial_os = "Linux"
enable_network_fingerprint_normalization = false
suppress_icmp_unreachable = true
use_tls_cover = true
enable_doh = false
doh_provider = "https://example.com/doh"
enable_http3_masquerading = false
use_qpack_headers = false
reality_cover_targets = ["cover1.example", "cover2.example"]
enable_traffic_padding = true
enable_timing_obfuscation = true
enable_protocol_mimicry = false
padding_strategy = "fixed"
max_padding_size = 512
"#;

    let cfg = StealthConfig::from_toml(toml).expect("parse stealth toml");
    assert_eq!(cfg.initial_browser, BrowserProfile::Firefox);
    assert_eq!(cfg.initial_os, OsProfile::Linux);
    assert!(!cfg.enable_network_fingerprint_normalization);
    assert!(cfg.suppress_icmp_unreachable);
    assert!(cfg.use_tls_cover);
    assert!(!cfg.enable_doh);
    assert_eq!(cfg.doh_provider, "https://example.com/doh");
    assert!(!cfg.enable_http3_masquerading);
    assert!(!cfg.use_qpack_headers);
    assert_eq!(
        cfg.reality_cover_targets,
        vec!["cover1.example".to_string(), "cover2.example".to_string()]
    );
    assert!(cfg.enable_traffic_padding);
    assert!(cfg.enable_timing_obfuscation);
    assert!(!cfg.enable_protocol_mimicry);
    assert_eq!(cfg.wire_shape, WireShape::FixedCell);
    assert_eq!(cfg.max_padding_size, 512);
}

#[test]
fn stealth_config_from_toml_ignores_unknown_keys() {
    let toml = r#"
[stealth]
initial_browser = "Chrome"
unknown_key = 123
"#;

    let cfg = StealthConfig::from_toml(toml).expect("parse with unknown keys");
    assert_eq!(cfg.initial_browser, BrowserProfile::Chrome);
}

// ---------------------------------------------------------------------------
// Phase 2: FixedCell wire shape (legacy PacketNormalize spelling)
// ---------------------------------------------------------------------------

#[test]
fn packet_normalize_spelling_maps_to_fixed_cell() {
    let toml = r#"
[stealth]
padding_strategy = "PacketNormalize"
normalize_target_size = 1200
"#;
    let cfg = StealthConfig::from_toml(toml).expect("parse PacketNormalize");
    assert_eq!(cfg.wire_shape, WireShape::FixedCell);
    assert_eq!(cfg.normalize_target_size, 1200);
}

#[test]
fn anti_dpi_preset_uses_persona_trace_with_target() {
    let cfg = StealthConfig::stealth_max();
    assert_eq!(cfg.wire_shape, WireShape::PersonaTrace);
    // Anti-DPI carries a normalize_target for operators who switch to FixedCell
    assert_eq!(cfg.normalize_target_size, 1200);
}

#[test]
fn off_preset_has_normalize_target_zero() {
    let cfg = StealthConfig::off();
    assert_eq!(cfg.normalize_target_size, 0);
    assert!(!cfg.enable_network_fingerprint_normalization);
    assert!(!cfg.suppress_icmp_unreachable);
    assert!(!cfg.enable_cover_ping);
}

// ---------------------------------------------------------------------------
// Phase 3: Cover PING scheduling
// ---------------------------------------------------------------------------

#[test]
fn stealth_preset_enables_cover_ping() {
    let cfg = StealthConfig::stealth();
    assert!(cfg.enable_cover_ping);
    // TODO-1054: no fixed interval — the persona trace owns the cadence.
    assert_eq!(cfg.cover_ping_interval_ms, 0);
}

#[test]
fn anti_dpi_preset_has_aggressive_cover_ping() {
    let cfg = StealthConfig::stealth_max();
    assert!(cfg.enable_cover_ping);
    assert_eq!(cfg.cover_ping_interval_ms, 0);
}

#[test]
fn cover_ping_config_roundtrips_toml() {
    // The deprecated interval key still parses but is ignored — only the
    // enable flag decides whether the persona trace may emit cover PINGs.
    let toml = r#"
[stealth]
enable_cover_ping = true
cover_ping_interval_ms = 5000
"#;
    let cfg = StealthConfig::from_toml(toml).expect("parse cover ping config");
    assert!(cfg.enable_cover_ping);
}

#[test]
fn performance_and_off_presets_disable_cover_ping() {
    for cfg in [StealthConfig::performance(), StealthConfig::off()] {
        assert!(!cfg.enable_cover_ping, "mode {:?} should have cover ping off", cfg.mode);
    }
}
