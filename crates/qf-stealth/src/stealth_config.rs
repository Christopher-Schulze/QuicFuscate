// --- 7. Stealth Manager and Configuration ---

use crate::{
    BrowserProfile, CoverTargetRotator, FingerprintProfile, OsProfile, RotationMode, StealthMode,
    TlsClientHelloProfileCatalog, WireShape,
};
use qf_common::env_utils::EnvSnapshot;

/// Maps a legacy or current padding-strategy spelling onto the TODO-1052
/// wire shape. `random`, `adaptive`, and `browser*` collapse onto
/// `PersonaTrace`; `fixed`/`constant`/`*normalize*` collapse onto
/// `FixedCell`. `off`/`performance` modes never install a ledger, so a
/// mapped shape there is inert.
fn parse_wire_shape_value(value: &str) -> Option<WireShape> {
    match value.trim().to_ascii_lowercase().as_str() {
        "random" | "1" | "adaptive" | "3" | "browser" | "browser_mimic" | "browser-mimic"
        | "browsermimic" | "mimic" | "4" | "persona-trace" | "persona_trace" | "trace" => {
            Some(WireShape::PersonaTrace)
        }
        "fixed" | "constant" | "2" | "5" | "normalize" | "packet-normalize" | "packetnormalize"
        | "packet_normalize" | "fixed-cell" | "fixed_cell" | "cell" => Some(WireShape::FixedCell),
        _ => None,
    }
}

/// The single wire image `dynamic` mode freezes at connect time (TODO-1059).
///
/// Once the connection is established the image never changes: escalation may
/// only move the repair-ratio hint and the Reality/MASQUE armed bit, never the
/// packet shape (padding set, timing, cover schedule, framing) or the AEAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicWireImage {
    /// Full stealth shape: persona-trace padding schedule, in-QUIC FEC,
    /// persona cover headers. The default when the operator sets no image.
    #[default]
    Stealth,
    /// Thin image: no stealth padding or cover schedule; the in-QUIC FEC
    /// wrapper stays allowed. Still AES-128-GCM — the AEGIS payload pin is a
    /// `performance` *mode* property, not a `dynamic` image.
    Performance,
}

/// DoH endpoint of every preset. Inert while a preset keeps DoH off, so that
/// switching DoH on needs no second key.
const DEFAULT_DOH_PROVIDER: &str = "https://cloudflare-dns.com/dns-query";

/// Next-session rotation interval of every preset without rotation. Inert until
/// rotation is switched on.
const DEFAULT_ROTATION_INTERVAL_SECS: u64 = 300;

/// Ultra-sophisticated configuration for the main StealthManager.
#[derive(Clone, Debug, PartialEq)]
pub struct StealthConfig {
    /// Selected high-level mode for behavior decisions.
    pub mode: StealthMode,
    /// The wire image frozen at connect when `mode` is `Dynamic`
    /// (TODO-1059). Inert in every other mode.
    pub dynamic_wire_image: DynamicWireImage,
    /// Optional serialized `maybenot` machine for the wire-defense adapter
    /// (TODO-1061). `None` by default: no preset ships a machine, and no
    /// machine loads unless an operator pins one after simulator evidence.
    /// The adapter only runs on stealth-family modes (`stealth`,
    /// `Stealth MAX`, `dynamic`, `manual`); `off`/`performance` ignore it.
    pub maybenot_machine: Option<String>,
    /// Cover-target hostnames for the Reality relay path (TODO-1048).
    ///
    /// Each entry is a `host` or `host:port` whose certificate the hop
    /// legitimately presents or relays. These are never used to emit an SNI
    /// that differs from the certificate name of the connection it travels on -
    /// the SNI!=certificate domain-fronting behavior was removed in TODO-1048.
    pub reality_cover_targets: Vec<String>,
    /// Initial browser profile for fingerprinting.
    pub initial_browser: BrowserProfile,
    /// Initial OS profile for fingerprinting.
    pub initial_os: OsProfile,
    /// Normalize decoded server-side tunnel ingress to the frozen OS profile.
    pub enable_network_fingerprint_normalization: bool,
    /// Suppress ICMP destination-unreachable traffic except PMTUD signals.
    pub suppress_icmp_unreachable: bool,
    /// Enable traffic padding to obscure packet sizes.
    pub enable_traffic_padding: bool,
    /// Enable timing obfuscation with random delays.
    pub enable_timing_obfuscation: bool,
    /// Enable protocol mimicry (make QUIC look like other protocols).
    pub enable_protocol_mimicry: bool,
    /// Enable fingerprint rotation for the NEXT session only (TODO-1056).
    /// The rotation worker advances the persona cursor a future dial reads;
    /// no timer ever starts a new handshake mid-connection. Active-connection
    /// disguise is the QUIC port migration draw, not persona rotation.
    pub enable_fingerprint_rotation: bool,
    /// Fingerprint rotation mode: Fixed (no rotation), Slots (configured slots), All (all profiles).
    /// Applies to the next-session cursor only.
    pub fingerprint_rotation_mode: RotationMode,
    /// Wire-image shape for stealth padding (TODO-1052): `PersonaTrace`
    /// replays captured persona length classes, `FixedCell` normalizes to
    /// `normalize_target_size`. Only reachable through stealth modes; `off`
    /// and `performance` install no ledger and add zero stealth bytes.
    pub wire_shape: WireShape,
    /// Shared wire byte budget: maximum stealth bytes (repairs + padding +
    /// cover) spent per second. Zero disables the ledger entirely.
    pub wire_cap_bytes_per_sec: u64,
    /// Shared wire byte budget: maximum stealth bytes in one drain burst.
    pub wire_cap_bytes_per_burst: u64,
    /// Maximum padding size in bytes.
    pub max_padding_size: usize,
    /// Next-session persona rotation interval in seconds (TODO-1056).
    /// Bounds the cursor advance rate only — never a handshake timer.
    pub fingerprint_rotation_interval: u64,
    /// Typed browser/OS slots propagated from the engine configuration.
    pub fingerprint_rotation_profiles: Vec<(BrowserProfile, OsProfile)>,
    /// Enable DNS-over-HTTPS for domain resolution.
    pub enable_doh: bool,
    /// DoH provider endpoint URL (e.g. Cloudflare DNS JSON API).
    pub doh_provider: String,
    /// Enable real-time rate choke (token/leaky bucket) to smooth observable bitrate.
    pub enable_realtime_choke: bool,
    /// Target bitrate for choke in Mbps (0 = disabled).
    pub choke_target_mbps: u32,
    /// Allowed burst window in milliseconds.
    pub choke_burst_ms: u32,
    /// Enable Dynamic mode (start as Base and escalate intelligently).
    pub dynamic_enabled: bool,
    /// Allow persona-shaped HTTP/3 request headers on outer-hop requests:
    /// MASQUE CONNECT requests and cover-target requests carry the active
    /// persona's header names. Inner tunnel streams (TUN carrier, auth
    /// exchanges) never carry browser headers — under AEAD nobody could
    /// read them anyway (TODO-1055).
    pub enable_http3_masquerading: bool,
    /// Allow the persona's QPACK profile (table capacity, blocked streams,
    /// static-index subset) when outer-hop headers are encoded. When false,
    /// the H3 layer runs with a minimal QPACK profile (TODO-1055).
    pub use_qpack_headers: bool,
    /// Target packet size in bytes for PacketNormalize padding strategy (0 = disabled).
    pub normalize_target_size: usize,
    /// Emit cover PING frames post-handshake (TODO-1054). When set, the
    /// persona trace inside the wire ledger decides when a PING is due and
    /// how long its datagram is — this is a policy switch, not a cadence.
    pub enable_cover_ping: bool,
    /// Deprecated: the fixed interval grid was removed in TODO-1054. The
    /// key still parses for config compatibility but its value is ignored —
    /// `enable_cover_ping` alone selects trace-driven emission vs. none.
    pub cover_ping_interval_ms: u64,
}

/// FEC operation modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FecMode {
    /// Disabled - no FEC.
    Off,
    /// Auto - adaptive FEC based on network conditions.
    Auto,
}

impl StealthConfig {
    fn env_first<const N: usize>(environment: &EnvSnapshot, names: [&str; N]) -> Option<String> {
        environment.first(names)
    }

    fn env_bool_first<const N: usize>(environment: &EnvSnapshot, names: [&str; N]) -> Option<bool> {
        environment.flag_first(names)
    }

    fn env_parse_first<T, const N: usize>(environment: &EnvSnapshot, names: [&str; N]) -> Option<T>
    where
        T: std::str::FromStr,
    {
        environment.parse_first(names)
    }

    #[doc(hidden)]
    pub fn transport_ack_threshold_override(&self, environment: &EnvSnapshot) -> Option<u64> {
        Self::env_parse_first(environment, ["QUICFUSCATE_ACK_THRESHOLD"]).filter(|n: &u64| *n > 0)
    }

    #[doc(hidden)]
    pub fn transport_ack_max_delay_override(&self, environment: &EnvSnapshot) -> Option<u64> {
        Self::env_parse_first(environment, ["QUICFUSCATE_ACK_MAX_DELAY_MS"])
    }

    #[doc(hidden)]
    pub fn transport_external_pacing_override(&self, environment: &EnvSnapshot) -> Option<bool> {
        Self::env_bool_first(environment, ["QUICFUSCATE_EXTERNAL_PACING"])
    }

    #[doc(hidden)]
    pub fn transport_padding_max_override(&self, environment: &EnvSnapshot) -> Option<usize> {
        Self::env_parse_first(
            environment,
            ["QUICFUSCATE_STEALTH_PADDING_MAX", "QUICFUSCATE_STEALTH_MAX_PADDING"],
        )
    }

    #[doc(hidden)]
    pub fn transport_wire_shape_override(&self, environment: &EnvSnapshot) -> Option<WireShape> {
        environment.first_with(
            ["QUICFUSCATE_STEALTH_PADDING_STRATEGY", "QUICFUSCATE_PADDING_STRATEGY"],
            parse_wire_shape_value,
        )
    }

    #[doc(hidden)]
    pub fn transport_jitter_override_us(&self, environment: &EnvSnapshot) -> Option<u32> {
        Self::env_parse_first(environment, ["QUICFUSCATE_STEALTH_JITTER_US"])
    }

    #[doc(hidden)]
    pub fn transport_adaptive_granularity_override(
        &self,
        environment: &EnvSnapshot,
    ) -> Option<u16> {
        Self::env_parse_first(environment, ["QUICFUSCATE_STEALTH_ADAPTIVE_GRAN"])
    }

    #[doc(hidden)]
    pub fn transport_mimic_bias_override(&self, environment: &EnvSnapshot) -> Option<u8> {
        environment.first_with(["QUICFUSCATE_STEALTH_MIMIC_BIAS"], |value| {
            match value.to_ascii_lowercase().as_str() {
                "1" | "very_small" | "safari" => Some(1),
                "2" | "small" | "firefox" => Some(2),
                "4" | "mobile" | "android" => Some(4),
                "3" | "default" | "chromium" | "chrome" | "edge" => Some(3),
                _ => None,
            }
        })
    }

    /// Creates Stealth mode - balanced features with minimal overhead (sweetspot).
    pub fn stealth() -> Self {
        Self {
            mode: StealthMode::Stealth,
            reality_cover_targets: vec![],
            // Fields removed during consolidation
            initial_browser: BrowserProfile::Chrome,
            initial_os: OsProfile::Windows,
            enable_network_fingerprint_normalization: true,
            suppress_icmp_unreachable: false,
            // Enable adaptive padding with a very small budget (sweetspot)
            // to retain near-zero overhead while smoothing packet sizes.
            enable_traffic_padding: true,
            // Minimal timing obfuscation for Stealth (very low impact)
            enable_timing_obfuscation: true,
            enable_protocol_mimicry: true,
            enable_fingerprint_rotation: false, // Simple Chrome profile
            fingerprint_rotation_mode: RotationMode::Fixed,
            wire_shape: WireShape::PersonaTrace,
            wire_cap_bytes_per_sec: 65536,
            wire_cap_bytes_per_burst: 16384,
            max_padding_size: 86, // Slightly higher for better smoothing
            fingerprint_rotation_interval: DEFAULT_ROTATION_INTERVAL_SECS,
            fingerprint_rotation_profiles: Vec::new(),
            enable_doh: true,
            doh_provider: DEFAULT_DOH_PROVIDER.to_string(),
            // Real-time choke: light smoothing in Stealth (disabled by default to avoid perf hits)
            enable_realtime_choke: false,
            choke_target_mbps: 0,
            choke_burst_ms: 0,
            // Dynamic disabled
            dynamic_enabled: false,
            dynamic_wire_image: DynamicWireImage::Stealth,
            maybenot_machine: None,
            enable_http3_masquerading: true,
            use_qpack_headers: true,
            normalize_target_size: 0,
            // Cover PING: enabled in Stealth mode — the persona trace
            // decides when a ping is due (TODO-1054), no fixed interval.
            enable_cover_ping: true,
            cover_ping_interval_ms: 0,
        }
    }

    /// Creates Anti-DPI mode - all features with aggressive settings.
    pub fn stealth_max() -> Self {
        let targets = CoverTargetRotator::broad_providers();
        Self {
            mode: StealthMode::StealthMax,
            // Reality cover targets replace the removed domain-fronting flag:
            // probe traffic relays to hosts that present their own certificate.
            reality_cover_targets: targets.targets().to_vec(),
            enable_http3_masquerading: true,
            use_qpack_headers: true,
            initial_browser: BrowserProfile::Chrome,
            initial_os: OsProfile::Windows,
            enable_network_fingerprint_normalization: true,
            suppress_icmp_unreachable: false,
            enable_traffic_padding: true,
            enable_timing_obfuscation: true, // Performance impact accepted
            enable_protocol_mimicry: true,
            enable_fingerprint_rotation: true,
            fingerprint_rotation_mode: RotationMode::All,
            wire_shape: WireShape::PersonaTrace,
            wire_cap_bytes_per_sec: 65536,
            wire_cap_bytes_per_burst: 16384,
            max_padding_size: 256,
            fingerprint_rotation_interval: 120, // next-session cursor cadence (never mid-connection)
            fingerprint_rotation_profiles: Vec::new(),
            enable_doh: true,
            doh_provider: DEFAULT_DOH_PROVIDER.to_string(),
            enable_realtime_choke: false,
            choke_target_mbps: 0,
            choke_burst_ms: 0,
            dynamic_enabled: false,
            dynamic_wire_image: DynamicWireImage::Stealth,
            maybenot_machine: None,
            // PacketNormalize: normalize to 1200 bytes in Anti-DPI (maximum size uniformity)
            normalize_target_size: 1200,
            // Cover PING: enabled — the persona trace decides when a ping
            // is due (TODO-1054), no fixed interval.
            enable_cover_ping: true,
            cover_ping_interval_ms: 0,
        }
    }

    /// Creates configuration from mode.
    pub fn from_mode(mode: StealthMode) -> Self {
        match mode {
            StealthMode::Off => Self::off(),
            StealthMode::Performance => Self::performance(),
            StealthMode::Stealth => Self::stealth(),
            StealthMode::StealthMax => Self::stealth_max(),
            StealthMode::Manual => Self::manual(),
            StealthMode::Dynamic => Self::dynamic(),
        }
    }

    /// Return the effective typed rotation pool for one connection runtime.
    ///
    /// Fixed mode has no rotation pool. Slots use the validated engine
    /// projection, while All uses the curated catalog shared by TLS metadata
    /// and runtime selection.
    pub fn rotation_profile_slots(&self) -> Vec<(BrowserProfile, OsProfile)> {
        if !self.enable_fingerprint_rotation {
            return Vec::new();
        }
        match self.fingerprint_rotation_mode {
            RotationMode::Fixed => Vec::new(),
            RotationMode::Slots => self.fingerprint_rotation_profiles.clone(),
            RotationMode::All => TlsClientHelloProfileCatalog::available_profiles(),
        }
    }

    /// Return the effective profiles as complete, deterministic fingerprints.
    pub fn rotation_profiles(&self) -> Vec<FingerprintProfile> {
        self.rotation_profile_slots()
            .into_iter()
            .map(|(browser, os)| FingerprintProfile::new(browser, os))
            .collect()
    }

    /// Personas a runtime works with: the rotation pool, or the initial persona
    /// alone when nothing rotates.
    pub fn runtime_profiles(&self) -> Vec<FingerprintProfile> {
        let pool = self.rotation_profiles();
        if pool.is_empty() {
            vec![FingerprintProfile::new(self.initial_browser, self.initial_os)]
        } else {
            pool
        }
    }

    /// Creates Off mode - no stealth features.
    pub fn off() -> Self {
        Self {
            mode: StealthMode::Off,
            reality_cover_targets: vec![],
            initial_browser: BrowserProfile::Chrome,
            initial_os: OsProfile::Windows,
            enable_network_fingerprint_normalization: false,
            suppress_icmp_unreachable: false,
            enable_traffic_padding: false,
            enable_timing_obfuscation: false,
            enable_protocol_mimicry: false,
            enable_fingerprint_rotation: false,
            fingerprint_rotation_mode: RotationMode::Fixed,
            wire_shape: WireShape::PersonaTrace,
            wire_cap_bytes_per_sec: 0,
            wire_cap_bytes_per_burst: 0,
            max_padding_size: 0,
            fingerprint_rotation_interval: DEFAULT_ROTATION_INTERVAL_SECS,
            fingerprint_rotation_profiles: Vec::new(),
            enable_doh: false,
            doh_provider: DEFAULT_DOH_PROVIDER.to_string(),
            enable_realtime_choke: false,
            choke_target_mbps: 0,
            choke_burst_ms: 0,
            dynamic_enabled: false,
            dynamic_wire_image: DynamicWireImage::Stealth,
            maybenot_machine: None,
            enable_http3_masquerading: false,
            use_qpack_headers: false,
            normalize_target_size: 0,
            enable_cover_ping: false,
            cover_ping_interval_ms: 0,
        }
    }

    /// Creates Manual mode - custom configuration.
    pub fn manual() -> Self {
        Self {
            mode: StealthMode::Manual,
            reality_cover_targets: vec![],
            initial_browser: BrowserProfile::Chrome,
            initial_os: OsProfile::Windows,
            enable_network_fingerprint_normalization: true,
            suppress_icmp_unreachable: false,
            enable_traffic_padding: false,
            enable_timing_obfuscation: false,
            enable_protocol_mimicry: false,
            enable_fingerprint_rotation: false,
            fingerprint_rotation_mode: RotationMode::Fixed,
            wire_shape: WireShape::PersonaTrace,
            wire_cap_bytes_per_sec: 0,
            wire_cap_bytes_per_burst: 0,
            // Inert until padding is switched on.
            max_padding_size: 256,
            fingerprint_rotation_interval: DEFAULT_ROTATION_INTERVAL_SECS,
            fingerprint_rotation_profiles: Vec::new(),
            enable_doh: false,
            doh_provider: DEFAULT_DOH_PROVIDER.to_string(),
            enable_realtime_choke: false,
            choke_target_mbps: 0,
            choke_burst_ms: 0,
            dynamic_enabled: false,
            dynamic_wire_image: DynamicWireImage::Stealth,
            maybenot_machine: None,
            enable_http3_masquerading: false,
            use_qpack_headers: false,
            normalize_target_size: 0,
            enable_cover_ping: false,
            cover_ping_interval_ms: 0,
        }
    }

    /// Creates Performance mode - Stealth baseline but with all costly features off.
    pub fn performance() -> Self {
        Self {
            mode: StealthMode::Performance,
            // No cover targets on the clean path: ordinary H3/QUIC unless
            // explicit Reality cover targets are configured.
            reality_cover_targets: vec![],
            enable_http3_masquerading: true,
            // QPACK on: real Chrome sends QPACK; omitting it breaks the browser fingerprint
            use_qpack_headers: true,
            // Fingerprint: stable Chromium/Windows baseline
            initial_browser: BrowserProfile::Chrome,
            initial_os: OsProfile::Windows,
            enable_network_fingerprint_normalization: true,
            suppress_icmp_unreachable: false,
            // Padding: completely off
            enable_traffic_padding: false,
            // Timing obfuscation / Flow shaping: off
            enable_timing_obfuscation: false,
            // Protocol mimicry (extra transformations): off
            enable_protocol_mimicry: false,
            // Fingerprint rotation: off
            enable_fingerprint_rotation: false,
            fingerprint_rotation_mode: RotationMode::Fixed,
            // Strategy is ignored when padding disabled
            wire_shape: WireShape::PersonaTrace,
            wire_cap_bytes_per_sec: 0,
            wire_cap_bytes_per_burst: 0,
            max_padding_size: 0,
            fingerprint_rotation_interval: DEFAULT_ROTATION_INTERVAL_SECS,
            fingerprint_rotation_profiles: Vec::new(),
            // DNS over HTTPS: ON in Performance per spec (Cloudflare)
            enable_doh: true,
            doh_provider: DEFAULT_DOH_PROVIDER.to_string(),
            // Real-time choke disabled for Performance
            enable_realtime_choke: false,
            choke_target_mbps: 0,
            choke_burst_ms: 0,
            dynamic_enabled: false,
            dynamic_wire_image: DynamicWireImage::Stealth,
            maybenot_machine: None,
            normalize_target_size: 0,
            enable_cover_ping: false,
            cover_ping_interval_ms: 0,
        }
    }

    /// `dynamic` freezes exactly one wire image at connect (TODO-1059). The
    /// default image is `Stealth`: persona-trace padding, in-QUIC FEC and
    /// persona cover headers are already in place from the first 1-RTT
    /// packet — escalation never thickens the shape mid-connection.
    pub fn dynamic() -> Self {
        Self::dynamic_with_image(DynamicWireImage::Stealth)
    }

    /// Builds `dynamic` for an explicit operator-selected wire image.
    /// `Performance` selects the thin image (no stealth padding, no cover
    /// schedule, in-QUIC FEC wrapper still allowed). Both images keep the
    /// AES-128-GCM payload — `engine_mode_uses_libaegis` pins AEGIS to the
    /// `performance` mode only, never to `dynamic`.
    pub fn dynamic_with_image(image: DynamicWireImage) -> Self {
        let mut cfg = match image {
            DynamicWireImage::Stealth => Self::stealth(),
            DynamicWireImage::Performance => Self::performance(),
        };
        cfg.mode = StealthMode::Dynamic;
        cfg.dynamic_enabled = true;
        cfg.dynamic_wire_image = image;
        cfg
    }

    /// Binds the legacy protocol-mimicry flag to the HTTP/3 and QPACK keys.
    ///
    /// The flag is intentionally treated as a bundle alias. This prevents a
    /// misleading state where `enable_protocol_mimicry=true` exists in config
    /// but no runtime-visible H3/TLS persona behavior is actually enabled.
    #[doc(hidden)]
    pub fn normalize_protocol_mimicry_bundle(&mut self) {
        if !self.enable_protocol_mimicry {
            return;
        }
        self.enable_http3_masquerading = true;
        self.use_qpack_headers = true;
    }
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self::stealth() // Default to Stealth mode
    }
}

impl StealthConfig {
    #[doc(hidden)]
    pub fn masque_env_flag(environment: &EnvSnapshot, name: &str) -> bool {
        Self::env_bool_first(environment, [name]).unwrap_or(false)
    }

    #[doc(hidden)]
    pub fn masque_proxy_override(environment: &EnvSnapshot) -> Option<String> {
        Self::env_first(environment, ["QUICFUSCATE_MASQUE_PROXY"])
    }

    /// Validate the configuration values.
    pub fn validate(&self) -> Result<(), String> {
        if self.enable_doh && self.doh_provider.is_empty() {
            return Err("doh_provider must not be empty when DoH is enabled".into());
        }
        if self.use_qpack_headers && !self.enable_http3_masquerading {
            return Err("qpack headers require HTTP/3 masquerading to be enabled".into());
        }

        if self.enable_realtime_choke && self.choke_target_mbps == 0 {
            return Err("realtime choke requires choke_target_mbps > 0".into());
        }
        if self.enable_fingerprint_rotation && self.fingerprint_rotation_interval == 0 {
            return Err("fingerprint rotation requires fingerprint_rotation_interval > 0".into());
        }
        if self.enable_fingerprint_rotation
            && matches!(self.fingerprint_rotation_mode, RotationMode::Slots)
            && self.fingerprint_rotation_profiles.is_empty()
        {
            return Err("slots rotation requires at least one profile slot".into());
        }
        if matches!(self.mode, StealthMode::Dynamic) && !self.dynamic_enabled {
            return Err("dynamic mode requires dynamic_enabled to remain enabled".into());
        }
        if matches!(self.mode, StealthMode::Performance)
            && (self.enable_timing_obfuscation
                || self.enable_traffic_padding
                || self.enable_realtime_choke)
        {
            return Err(
                "performance mode cannot enable timing obfuscation/padding/realtime choke".into()
            );
        }
        if matches!(self.mode, StealthMode::Off)
            && (self.enable_http3_masquerading
                || self.use_qpack_headers
                || self.enable_traffic_padding
                || self.enable_timing_obfuscation
                || self.enable_protocol_mimicry
                || self.enable_realtime_choke
                || self.dynamic_enabled)
        {
            return Err("off mode cannot enable stealth transport/runtime features".into());
        }
        if let Some(invalid) = self.reality_cover_targets.iter().find(|t| !is_valid_cover_target(t))
        {
            return Err(format!(
                "stealth.reality_cover_targets entry '{invalid}' is not a valid host or host:port"
            ));
        }
        Ok(())
    }
}

/// A Reality cover target is a `host` or `host:port` whose certificate the hop
/// presents or relays. Hostnames must not carry whitespace, userinfo, path or
/// port garbage - the entry names a real endpoint.
fn is_valid_cover_target(target: &str) -> bool {
    let target = target.trim();
    if target.is_empty() {
        return false;
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) => {
            if host.starts_with('[') {
                // [v6]:port form
                let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) else {
                    return false;
                };
                if inner.parse::<std::net::Ipv6Addr>().is_err() {
                    return false;
                }
                (host, Some(port))
            } else {
                if host.contains(':') {
                    return false;
                }
                (host, Some(port))
            }
        }
        None => (target, None),
    };
    if let Some(port) = port {
        if !port.parse::<u16>().is_ok_and(|p| p > 0) {
            return false;
        }
    }
    let host = host.trim_matches(|c| c == '[' || c == ']');
    !host.is_empty()
        && !host.chars().any(char::is_whitespace)
        && !host.contains(['/', '?', '#', '@'])
}

#[cfg(test)]
mod tests {
    use super::StealthConfig;
    use crate::{StealthMode, WireShape};

    #[test]
    fn mode_constructors_preserve_distinct_runtime_contracts() {
        let off = StealthConfig::off();
        assert_eq!(off.mode, StealthMode::Off);
        assert!(!off.enable_http3_masquerading);
        assert!(!off.enable_traffic_padding);

        let stealth = StealthConfig::stealth();
        assert_eq!(stealth.mode, StealthMode::Stealth);
        assert_eq!(stealth.wire_shape, WireShape::PersonaTrace);
        assert_eq!(stealth.wire_cap_bytes_per_sec, 65536);

        let intelligent = StealthConfig::dynamic();
        assert_eq!(intelligent.mode, StealthMode::Dynamic);
        assert!(intelligent.dynamic_enabled);
    }

    #[test]
    fn validation_rejects_cross_field_inconsistencies() {
        let mut config = StealthConfig::manual();
        config.use_qpack_headers = true;
        assert_eq!(
            config.validate(),
            Err("qpack headers require HTTP/3 masquerading to be enabled".to_owned())
        );

        config.use_qpack_headers = false;
        config.enable_realtime_choke = true;
        assert_eq!(
            config.validate(),
            Err("realtime choke requires choke_target_mbps > 0".to_owned())
        );
    }

    #[test]
    fn reality_cover_targets_validate_host_or_host_port() {
        let mut config = StealthConfig::manual();
        config.reality_cover_targets =
            vec!["cdn.example".to_string(), "relay.example:8443".to_string()];
        assert!(config.validate().is_ok());

        config.reality_cover_targets = vec!["bad host".to_string()];
        assert!(config.validate().is_err());
        config.reality_cover_targets = vec!["host:notaport".to_string()];
        assert!(config.validate().is_err());
        config.reality_cover_targets = vec![":443".to_string()];
        assert!(config.validate().is_err());
    }

    // TODO-1059: `mode = "dynamic"` freezes one wire image at connect. The
    // image preset owns the whole packet shape — per-key shape overrides stay
    // inert so the operator cannot accidentally unfreeze the image.
}
