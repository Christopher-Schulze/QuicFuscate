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
    /// Enable TLS Cover extras (synthetic cert chain, cover PSK).
    pub use_tls_cover: bool,
    /// Allow the persona's QPACK profile (table capacity, blocked streams,
    /// static-index subset) when outer-hop headers are encoded. When false,
    /// the H3 layer runs with a minimal QPACK profile (TODO-1055).
    pub use_qpack_headers: bool,
    /// Enable payload compression before encryption.
    pub compress_enabled: bool,
    /// Minimum payload length in bytes before compression is attempted.
    pub compress_min_len: usize,
    /// Compression level (higher = better ratio, more CPU).
    pub compress_level: i32,
    /// MIME patterns allowed for compression (e.g. "text/*").
    pub compress_allow: Vec<String>,
    /// MIME patterns excluded from compression (e.g. "image/*").
    pub compress_deny: Vec<String>,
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

    fn env_csv_first<const N: usize>(
        environment: &EnvSnapshot,
        names: [&str; N],
    ) -> Option<Vec<String>> {
        Self::env_first(environment, names).map(|value| {
            value
                .split(',')
                .map(|entry| entry.trim().to_string())
                .filter(|entry| !entry.is_empty())
                .collect()
        })
    }

    fn apply_compression_env_overrides(
        policy: &mut qf_compress::CompressionPolicy,
        environment: &EnvSnapshot,
    ) {
        if let Some(enabled) = Self::env_bool_first(environment, ["QUICFUSCATE_COMPRESS"]) {
            policy.enabled = enabled;
        }
        if let Some(min_len) = Self::env_parse_first(environment, ["QUICFUSCATE_COMPRESS_MIN"]) {
            policy.min_len = min_len;
        }
        if let Some(level) = Self::env_parse_first(environment, ["QUICFUSCATE_COMPRESS_LEVEL"]) {
            policy.level = level;
        }
        if let Some(allow) = Self::env_csv_first(environment, ["QUICFUSCATE_COMPRESS_ALLOW"]) {
            policy.allow = allow;
        }
        if let Some(deny) = Self::env_csv_first(environment, ["QUICFUSCATE_COMPRESS_DENY"]) {
            policy.deny = deny;
        }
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
            use_tls_cover: true,
            use_qpack_headers: true,
            compress_enabled: true,
            compress_min_len: 256,
            compress_level: 5,
            compress_allow: vec!["text/*".into(), "application/json".into()],
            compress_deny: vec![
                "image/*".into(),
                "video/*".into(),
                "audio/*".into(),
                "application/zip".into(),
            ],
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
            use_tls_cover: true,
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
            // Aggressive compression defaults for Anti-DPI traffic (textual payloads)
            compress_enabled: true,
            compress_min_len: 128,
            compress_level: 7,
            compress_allow: vec!["text/*".into(), "application/json".into()],
            compress_deny: vec![
                "image/*".into(),
                "video/*".into(),
                "audio/*".into(),
                "application/zip".into(),
            ],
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
            use_tls_cover: false,
            use_qpack_headers: false,
            compress_enabled: false,
            compress_min_len: 1024,
            compress_level: 3,
            compress_allow: Vec::new(),
            compress_deny: Vec::new(),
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
            use_tls_cover: false,
            use_qpack_headers: false,
            compress_enabled: false,
            compress_min_len: 256,
            compress_level: 5,
            compress_allow: Vec::new(),
            compress_deny: Vec::new(),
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
            use_tls_cover: true,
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
            compress_enabled: false,
            compress_min_len: 512,
            compress_level: 3,
            compress_allow: Vec::new(),
            compress_deny: vec!["*/*".into()],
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

    /// Binds the legacy protocol-mimicry flag to concrete H3/TLS cover knobs.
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
        self.use_tls_cover = true;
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

    /// Parses a TOML string and constructs a `StealthConfig` from the
    /// `[stealth]` table. Unknown keys are ignored. This does not apply
    /// environment overrides; call `apply_env_overrides` separately if needed.
    pub fn from_toml(s: &str) -> Result<Self, Box<dyn std::error::Error>> {
        #[derive(serde::Deserialize)]
        struct Root {
            stealth: Option<Section>,
            compression: Option<CompSection>,
        }

        #[derive(serde::Deserialize)]
        struct Section {
            mode: Option<StealthMode>,
            initial_browser: Option<BrowserProfile>,
            initial_os: Option<OsProfile>,
            enable_network_fingerprint_normalization: Option<bool>,
            suppress_icmp_unreachable: Option<bool>,
            #[serde(alias = "use_tls_cover_extras")]
            use_tls_cover: Option<bool>,
            enable_doh: Option<bool>,
            doh_provider: Option<String>,
            enable_http3_masquerading: Option<bool>,
            use_qpack_headers: Option<bool>,
            enable_domain_fronting: Option<bool>,
            fronting_domains: Option<Vec<String>>,
            reality_cover_targets: Option<Vec<String>>,
            enable_traffic_padding: Option<bool>,
            enable_timing_obfuscation: Option<bool>,
            enable_protocol_mimicry: Option<bool>,
            padding_strategy: Option<String>,
            wire_shape: Option<String>,
            wire_cap_bytes_per_sec: Option<u64>,
            wire_cap_bytes_per_burst: Option<u64>,
            max_padding_size: Option<usize>,
            enable_fingerprint_rotation: Option<bool>,
            fingerprint_rotation_interval: Option<u64>,
            enable_realtime_choke: Option<bool>,
            choke_target_mbps: Option<u32>,
            choke_burst_ms: Option<u32>,
            dynamic_enabled: Option<bool>,
            dynamic_wire_image: Option<DynamicWireImage>,
            maybenot_machine: Option<String>,
            // Removed in TODO-1055 — keys stay parseable for config
            // compatibility; `enable_server_push_cover = true` is rejected.
            enable_server_push_cover: Option<bool>,
            server_push_intensity: Option<f32>,
            server_push_base_path: Option<String>,
            server_push_burst_interval: Option<u64>,
            normalize_target_size: Option<usize>,
            enable_cover_ping: Option<bool>,
            cover_ping_interval_ms: Option<u64>,
        }
        #[derive(serde::Deserialize)]
        struct CompSection {
            enabled: Option<bool>,
            min_len: Option<usize>,
            level: Option<i32>,
            allow: Option<Vec<String>>,
            deny: Option<Vec<String>>,
        }

        fn parse_padding_strategy(value: &str) -> Option<WireShape> {
            parse_wire_shape_value(value)
        }

        let root: Root = toml::from_str(s)?;
        let mut cfg = StealthConfig::default();
        if let Some(sec) = root.stealth {
            if let Some(mode) = sec.mode {
                cfg = StealthConfig::from_mode(mode);
                // TODO-1059: for `dynamic` the wire image is part of the
                // preset, so it must be selected before the per-key overrides
                // below land on top of it.
                if cfg.mode == StealthMode::Dynamic {
                    if let Some(image) = sec.dynamic_wire_image {
                        cfg = StealthConfig::dynamic_with_image(image);
                    }
                }
            }
            if let Some(v) = sec.initial_browser {
                cfg.initial_browser = v;
            }
            if let Some(v) = sec.initial_os {
                cfg.initial_os = v;
            }
            if let Some(v) = sec.enable_network_fingerprint_normalization {
                cfg.enable_network_fingerprint_normalization = v;
            }
            if let Some(v) = sec.suppress_icmp_unreachable {
                cfg.suppress_icmp_unreachable = v;
            }
            if let Some(v) = sec.use_tls_cover {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.use_tls_cover = v;
                }
            }
            if let Some(v) = sec.enable_doh {
                cfg.enable_doh = v;
            }
            if let Some(v) = sec.doh_provider {
                cfg.doh_provider = v;
            }
            if let Some(v) = sec.enable_http3_masquerading {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.enable_http3_masquerading = v;
                }
            }
            if let Some(v) = sec.use_qpack_headers {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.use_qpack_headers = v;
                }
            }
            if sec.enable_domain_fronting == Some(true) {
                return Err(
                    "stealth.enable_domain_fronting was removed in TODO-1048: SNI must equal the certificate name of the hop; set stealth.reality_cover_targets to the Reality cover hosts instead"
                        .into(),
                );
            }
            if let Some(v) = sec.fronting_domains {
                // Deprecated alias: entries become cover targets - hostnames the
                // hop presents or relays, never an SNI/certificate mismatch.
                cfg.reality_cover_targets = v;
            }
            if let Some(v) = sec.reality_cover_targets {
                cfg.reality_cover_targets = v;
            }
            if sec.maybenot_machine.is_some() {
                cfg.maybenot_machine = sec.maybenot_machine;
            }
            // TODO-1059: under `dynamic` the image preset owns the whole wire
            // shape — the per-key shape overrides stay inert so `mode =
            // "dynamic"` alone always yields the frozen image.
            if let Some(v) = sec.enable_traffic_padding {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.enable_traffic_padding = v;
                }
            }
            if let Some(v) = sec.enable_timing_obfuscation {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.enable_timing_obfuscation = v;
                }
            }
            if let Some(v) = sec.enable_protocol_mimicry {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.enable_protocol_mimicry = v;
                }
            }
            if cfg.mode != StealthMode::Dynamic {
                if let Some(v) = sec.padding_strategy.as_deref().and_then(parse_padding_strategy) {
                    cfg.wire_shape = v;
                }
                if let Some(v) = sec.wire_shape.as_deref().and_then(parse_padding_strategy) {
                    cfg.wire_shape = v;
                }
            }
            if let Some(v) = sec.wire_cap_bytes_per_sec {
                cfg.wire_cap_bytes_per_sec = v;
            }
            if let Some(v) = sec.wire_cap_bytes_per_burst {
                cfg.wire_cap_bytes_per_burst = v;
            }
            if let Some(v) = sec.max_padding_size {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.max_padding_size = v;
                }
            }
            if let Some(v) = sec.enable_fingerprint_rotation {
                cfg.enable_fingerprint_rotation = v;
            }
            if let Some(v) = sec.fingerprint_rotation_interval {
                cfg.fingerprint_rotation_interval = v;
            }
            if let Some(v) = sec.enable_realtime_choke {
                cfg.enable_realtime_choke = v;
            }
            if let Some(v) = sec.choke_target_mbps {
                cfg.choke_target_mbps = v;
            }
            if let Some(v) = sec.choke_burst_ms {
                cfg.choke_burst_ms = v;
            }
            if let Some(v) = sec.dynamic_enabled {
                cfg.dynamic_enabled = v;
            }
            if cfg.mode != StealthMode::Dynamic {
                if let Some(image) = sec.dynamic_wire_image {
                    cfg.dynamic_wire_image = image;
                }
            }
            if sec.enable_server_push_cover == Some(true) {
                return Err(
                    "stealth.enable_server_push_cover was removed in TODO-1055: fake PUSH_PROMISE bursts only spent the wire budget on header bytes no observer could read; persona-shaped requests run on the outer MASQUE hop and debit the wire ledger"
                        .into(),
                );
            }
            // server_push_intensity, server_push_base_path and
            // server_push_burst_interval are parsed and ignored.
            let _ = (
                sec.server_push_intensity,
                sec.server_push_base_path,
                sec.server_push_burst_interval,
            );
            if let Some(v) = sec.normalize_target_size {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.normalize_target_size = v;
                }
            }
            if let Some(v) = sec.enable_cover_ping {
                if cfg.mode != StealthMode::Dynamic {
                    cfg.enable_cover_ping = v;
                }
            }
            if let Some(v) = sec.cover_ping_interval_ms {
                cfg.cover_ping_interval_ms = v;
            }
        }
        if let Some(c) = root.compression {
            if let Some(v) = c.enabled {
                cfg.compress_enabled = v;
            }
            if let Some(v) = c.min_len {
                cfg.compress_min_len = v;
            }
            if let Some(v) = c.level {
                cfg.compress_level = v;
            }
            if let Some(v) = c.allow {
                cfg.compress_allow = v;
            }
            if let Some(v) = c.deny {
                cfg.compress_deny = v;
            }
            // Push to global compression policy
            qf_compress::set_global_policy(qf_compress::CompressionPolicy {
                enabled: cfg.compress_enabled,
                min_len: cfg.compress_min_len,
                level: cfg.compress_level,
                allow: cfg.compress_allow.clone(),
                deny: cfg.compress_deny.clone(),
            });
        }
        cfg.normalize_protocol_mimicry_bundle();
        Ok(cfg)
    }

    /// Reads a TOML file at `path` and delegates to [`StealthConfig::from_toml`].
    /// Environment overrides are not applied automatically.
    pub fn from_file(path: &std::path::Path) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = std::fs::read_to_string(path)?;
        Self::from_toml(&contents)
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
        if !self.use_tls_cover {
            // Informative notice: TLS Cover extras are automatically disabled
            // (CertChainEmulator, cover PSK/tickets). Real TLS path remains fully active.
            log::warn!(
                "TLS Cover extras disabled: synthetic cert chain and cover PSK are not used"
            );
        }
        Ok(())
    }

    /// Applies environment variable overrides for stealth settings.
    /// Supported variables:
    /// - QUICFUSCATE_BROWSER / QUICFUSCATE_BROWSER_PROFILE: chrome|firefox|safari|edge (case-insensitive)
    /// - QUICFUSCATE_OS / QUICFUSCATE_OS_PROFILE: windows|linux|macos|android|ios (case-insensitive)
    /// - QUICFUSCATE_NETWORK_FINGERPRINT_NORMALIZATION: 0|1|true|false
    /// - QUICFUSCATE_SUPPRESS_ICMP_UNREACHABLE: 0|1|true|false
    /// - QUICFUSCATE_USE_TLS_COVER_EXTRAS: 0|1|true|false
    /// - QUICFUSCATE_DOH / QUICFUSCATE_DOH_ENABLED: 0|1|true|false
    /// - QUICFUSCATE_DOH_PROVIDER: URL
    /// - QUICFUSCATE_REALITY_COVER_TARGETS: comma-separated host or host:port list
    ///   (QUICFUSCATE_FRONTING_DOMAINS is accepted as a deprecated alias)
    /// - QUICFUSCATE_H3_MASQUERADE: 0|1|true|false
    /// - QUICFUSCATE_QPACK: 0|1|true|false
    /// - QUICFUSCATE_STEALTH_PADDING: 0|1|true|false
    /// - QUICFUSCATE_STEALTH_PADDING_MAX / QUICFUSCATE_STEALTH_MAX_PADDING: integer bytes
    /// - QUICFUSCATE_STEALTH_PADDING_STRATEGY / QUICFUSCATE_PADDING_STRATEGY: random|fixed|adaptive|browser|browser-mimic|1|2|3|4
    /// - QUICFUSCATE_FINGERPRINT_ROTATION: 0|1|true|false
    /// - QUICFUSCATE_FINGERPRINT_ROTATION_INTERVAL: integer seconds
    ///
    /// Removed in TODO-1055 (parsed and ignored / `true` warns):
    /// QUICFUSCATE_SERVER_PUSH_COVER, QUICFUSCATE_SERVER_PUSH_INTENSITY,
    /// QUICFUSCATE_SERVER_PUSH_BASE_PATH, QUICFUSCATE_SERVER_PUSH_BURST_INTERVAL.
    pub fn apply_env_overrides(&mut self) {
        let environment = EnvSnapshot::capture();
        self.apply_env_overrides_with_snapshot(&environment);
    }

    #[doc(hidden)]
    pub fn apply_env_overrides_with_snapshot(&mut self, environment: &EnvSnapshot) {
        // Primary mode override first (sets a known baseline)
        if let Some(v) = Self::env_first(environment, ["QUICFUSCATE_STEALTH_MODE"]) {
            let m = v.trim();
            *self = match m {
                "performance" => StealthConfig::performance(),
                "stealth" => StealthConfig::stealth(),
                "Stealth MAX" => StealthConfig::stealth_max(),
                "dynamic" => StealthConfig::dynamic(),
                "manual" => StealthConfig::manual(),
                "off" => StealthConfig::off(),
                _ => {
                    log::warn!("Unknown QUICFUSCATE_STEALTH_MODE='{}' - ignoring", m);
                    self.clone()
                }
            };
        }

        if let Some(bp) = environment
            .first_with(["QUICFUSCATE_BROWSER", "QUICFUSCATE_BROWSER_PROFILE"], Self::parse_browser)
        {
            self.initial_browser = bp;
        }
        if let Some(os) =
            environment.first_with(["QUICFUSCATE_OS", "QUICFUSCATE_OS_PROFILE"], Self::parse_os)
        {
            self.initial_os = os;
        }
        if let Some(b) =
            Self::env_bool_first(environment, ["QUICFUSCATE_NETWORK_FINGERPRINT_NORMALIZATION"])
        {
            self.enable_network_fingerprint_normalization = b;
        }
        if let Some(b) =
            Self::env_bool_first(environment, ["QUICFUSCATE_SUPPRESS_ICMP_UNREACHABLE"])
        {
            self.suppress_icmp_unreachable = b;
        }
        if let Some(b) = Self::env_bool_first(
            environment,
            ["QUICFUSCATE_USE_TLS_COVER_EXTRAS", "QUICFUSCATE_USE_TLS_COVER"],
        ) {
            self.use_tls_cover = b;
        }
        if let Some(b) =
            Self::env_bool_first(environment, ["QUICFUSCATE_DOH", "QUICFUSCATE_DOH_ENABLED"])
        {
            self.enable_doh = b;
        }
        if let Some(v) = Self::env_first(environment, ["QUICFUSCATE_DOH_PROVIDER"]) {
            self.doh_provider = v;
        }
        if Self::env_bool_first(environment, ["QUICFUSCATE_FRONTING"]) == Some(true) {
            log::warn!(
                "QUICFUSCATE_FRONTING was removed in TODO-1048 (SNI must equal the hop certificate name); set QUICFUSCATE_REALITY_COVER_TARGETS instead"
            );
        }
        if Self::env_bool_first(environment, ["QUICFUSCATE_SERVER_PUSH_COVER"]) == Some(true) {
            log::warn!(
                "QUICFUSCATE_SERVER_PUSH_COVER was removed in TODO-1055: fake PUSH_PROMISE bursts only spent the wire budget on header bytes no observer could read"
            );
        }
        if let Some(domains) = Self::env_csv_first(
            environment,
            ["QUICFUSCATE_REALITY_COVER_TARGETS", "QUICFUSCATE_FRONTING_DOMAINS"],
        ) {
            self.reality_cover_targets = domains;
        }
        if let Some(b) = Self::env_bool_first(environment, ["QUICFUSCATE_H3_MASQUERADE"]) {
            self.enable_http3_masquerading = b;
        }
        if let Some(b) = Self::env_bool_first(environment, ["QUICFUSCATE_QPACK"]) {
            self.use_qpack_headers = b;
        }
        if let Some(b) = Self::env_bool_first(environment, ["QUICFUSCATE_STEALTH_PADDING"]) {
            self.enable_traffic_padding = b;
        }
        if let Some(n) = Self::env_parse_first(
            environment,
            ["QUICFUSCATE_STEALTH_PADDING_MAX", "QUICFUSCATE_STEALTH_MAX_PADDING"],
        ) {
            self.max_padding_size = n;
        }
        if let Some(shape) = self.transport_wire_shape_override(environment) {
            self.wire_shape = shape;
        }
        if let Some(b) = Self::env_bool_first(environment, ["QUICFUSCATE_FINGERPRINT_ROTATION"]) {
            self.enable_fingerprint_rotation = b;
        }
        if let Some(n) =
            Self::env_parse_first(environment, ["QUICFUSCATE_FINGERPRINT_ROTATION_INTERVAL"])
        {
            self.fingerprint_rotation_interval = n;
        }

        // Compression policy overrides
        let mut pol = qf_compress::global_policy_with_snapshot(environment);
        Self::apply_compression_env_overrides(&mut pol, environment);
        qf_compress::set_global_policy(pol);

        // Optional fine-grained overrides
        if let Some(b) = Self::env_bool_first(environment, ["QUICFUSCATE_CHOKE_ENABLE"]) {
            self.enable_realtime_choke = b;
        }
        if let Some(n) = Self::env_parse_first(environment, ["QUICFUSCATE_CHOKE_TARGET_MBPS"]) {
            self.choke_target_mbps = n;
        }
        if let Some(n) = Self::env_parse_first(environment, ["QUICFUSCATE_CHOKE_BURST_MS"]) {
            self.choke_burst_ms = n;
        }
        if let Some(b) = Self::env_bool_first(environment, ["QUICFUSCATE_STEALTH_DYNAMIC"]) {
            self.dynamic_enabled = b;
        }
        self.normalize_protocol_mimicry_bundle();
    }

    fn parse_browser(s: &str) -> Option<BrowserProfile> {
        match s.trim().to_ascii_lowercase().as_str() {
            "chrome" => Some(BrowserProfile::Chrome),
            "firefox" => Some(BrowserProfile::Firefox),
            "safari" => Some(BrowserProfile::Safari),
            "edge" => Some(BrowserProfile::Edge),
            _ => None,
        }
    }

    fn parse_os(s: &str) -> Option<OsProfile> {
        match s.trim().to_ascii_lowercase().as_str() {
            "windows" | "win" => Some(OsProfile::Windows),
            "linux" => Some(OsProfile::Linux),
            "mac" | "macos" | "darwin" => Some(OsProfile::MacOS),
            "android" => Some(OsProfile::Android),
            "ios" => Some(OsProfile::IOS),
            _ => None,
        }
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
    use crate::{BrowserProfile, DynamicWireImage, OsProfile, StealthMode, WireShape};
    use qf_common::env_utils::EnvSnapshot;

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
        assert!(stealth.use_tls_cover);

        let intelligent = StealthConfig::dynamic();
        assert_eq!(intelligent.mode, StealthMode::Dynamic);
        assert!(intelligent.dynamic_enabled);
    }

    #[test]
    fn toml_projection_applies_mode_before_explicit_fields() {
        let config = StealthConfig::from_toml(
            "[stealth]\nmode = 'Stealth MAX'\ninitial_browser = 'Firefox'\ninitial_os = 'Linux'\nmax_padding_size = 384\n",
        )
        .expect("parse stealth configuration");

        assert_eq!(config.mode, StealthMode::StealthMax);
        assert_eq!(config.initial_browser, BrowserProfile::Firefox);
        assert_eq!(config.initial_os, OsProfile::Linux);
        assert_eq!(config.max_padding_size, 384);
        assert!(!config.reality_cover_targets.is_empty());
    }

    #[test]
    fn snapshot_mode_baseline_precedes_granular_overrides() {
        let environment = EnvSnapshot::from_pairs([
            ("QUICFUSCATE_STEALTH_MODE", "manual"),
            ("QUICFUSCATE_BROWSER", "safari"),
            ("QUICFUSCATE_OS", "macos"),
            ("QUICFUSCATE_STEALTH_PADDING", "true"),
            ("QUICFUSCATE_STEALTH_PADDING_STRATEGY", "browser-mimic"),
            ("QUICFUSCATE_STEALTH_PADDING_MAX", "192"),
            ("QUICFUSCATE_STEALTH_DYNAMIC", "false"),
            ("QUICFUSCATE_H3_MASQUERADE", "false"),
            ("QUICFUSCATE_QPACK", "false"),
            ("QUICFUSCATE_USE_TLS_COVER", "false"),
            ("QUICFUSCATE_SERVER_PUSH_COVER", "false"),
        ]);
        let mut config = StealthConfig::off();
        config.enable_protocol_mimicry = true;
        config.apply_env_overrides_with_snapshot(&environment);

        assert_eq!(config.mode, StealthMode::Manual);
        assert_eq!(config.initial_browser, BrowserProfile::Safari);
        assert_eq!(config.initial_os, OsProfile::MacOS);
        // Legacy "browser-mimic" maps onto the persona trace shape.
        assert_eq!(config.wire_shape, WireShape::PersonaTrace);
        assert_eq!(config.max_padding_size, 192);
        assert!(!config.enable_http3_masquerading);
        assert!(!config.use_qpack_headers);
        assert!(!config.use_tls_cover);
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

    #[test]
    fn removed_domain_fronting_key_fails_toml_parse() {
        let toml = "[stealth]\nenable_domain_fronting = true\n";
        match StealthConfig::from_toml(toml) {
            Err(err) => assert!(err.to_string().contains("reality_cover_targets")),
            Ok(_) => panic!("fronting must be rejected"),
        }
    }

    #[test]
    fn legacy_fronting_domains_map_to_cover_targets() {
        let toml = "[stealth]\nfronting_domains = [\"a.example\", \"b.example\"]\n";
        let cfg = StealthConfig::from_toml(toml).expect("legacy alias maps");
        assert_eq!(cfg.reality_cover_targets, vec!["a.example", "b.example"]);
    }

    // TODO-1059: `mode = "dynamic"` freezes one wire image at connect. The
    // image preset owns the whole packet shape — per-key shape overrides stay
    // inert so the operator cannot accidentally unfreeze the image.

    #[test]
    fn toml_dynamic_defaults_to_stealth_image() {
        let cfg =
            StealthConfig::from_toml("[stealth]\nmode = 'dynamic'\n").expect("parse dynamic mode");
        assert_eq!(cfg.mode, StealthMode::Dynamic);
        assert_eq!(cfg.dynamic_wire_image, DynamicWireImage::Stealth);
        assert!(cfg.enable_traffic_padding);
        assert!(cfg.enable_timing_obfuscation);
        assert!(cfg.enable_protocol_mimicry);
        assert_eq!(cfg.wire_shape, WireShape::PersonaTrace);
        assert!(cfg.enable_cover_ping);
    }

    #[test]
    fn toml_dynamic_ignores_every_shape_override() {
        let toml = "[stealth]\n\
            mode = 'dynamic'\n\
            use_tls_cover = false\n\
            enable_http3_masquerading = false\n\
            use_qpack_headers = false\n\
            enable_traffic_padding = false\n\
            enable_timing_obfuscation = false\n\
            enable_protocol_mimicry = false\n\
            padding_strategy = 'fixed-cell'\n\
            wire_shape = 'fixed-cell'\n\
            max_padding_size = 0\n\
            normalize_target_size = 1400\n\
            enable_cover_ping = false\n\
            reality_cover_targets = ['cdn.example']\n\
            doh_provider = 'https://dns.quad9.net/dns-query'\n";
        let cfg = StealthConfig::from_toml(toml).expect("parse dynamic with overrides");

        // The frozen stealth image wins over every shape key.
        assert_eq!(cfg.dynamic_wire_image, DynamicWireImage::Stealth);
        assert!(cfg.enable_traffic_padding, "padding key must be inert");
        assert!(cfg.enable_timing_obfuscation, "timing key must be inert");
        assert!(cfg.enable_protocol_mimicry, "mimicry key must be inert");
        assert!(cfg.enable_http3_masquerading, "masquerade key must be inert");
        assert!(cfg.use_qpack_headers, "qpack key must be inert");
        assert!(cfg.use_tls_cover, "tls-cover key must be inert");
        assert!(cfg.enable_cover_ping, "cover-ping key must be inert");
        assert_eq!(cfg.wire_shape, WireShape::PersonaTrace, "shape keys must be inert");
        assert_ne!(cfg.max_padding_size, 0, "max_padding_size must be inert");
        assert_ne!(cfg.normalize_target_size, 1400, "normalize_target must be inert");

        // Non-shape keys still apply: persona identity, cover targets, DoH.
        assert_eq!(cfg.reality_cover_targets, vec!["cdn.example"]);
        assert_eq!(cfg.doh_provider, "https://dns.quad9.net/dns-query");
    }

    #[test]
    fn toml_dynamic_wire_image_performance_selects_thin_image() {
        let toml = "[stealth]\n\
            mode = 'dynamic'\n\
            dynamic_wire_image = 'performance'\n\
            enable_traffic_padding = true\n";
        let cfg = StealthConfig::from_toml(toml).expect("parse performance image");
        assert_eq!(cfg.mode, StealthMode::Dynamic);
        assert_eq!(cfg.dynamic_wire_image, DynamicWireImage::Performance);
        assert!(!cfg.enable_traffic_padding, "thin image owns padding — key inert");
        assert!(!cfg.enable_timing_obfuscation);
        assert!(!cfg.enable_protocol_mimicry);
        assert!(!cfg.enable_cover_ping);
    }

    #[test]
    fn toml_explicit_modes_still_honor_shape_overrides() {
        let toml = "[stealth]\n\
            mode = 'stealth'\n\
            enable_traffic_padding = false\n\
            max_padding_size = 96\n\
            enable_cover_ping = false\n";
        let cfg = StealthConfig::from_toml(toml).expect("parse stealth overrides");
        assert_eq!(cfg.mode, StealthMode::Stealth);
        assert!(!cfg.enable_traffic_padding);
        assert_eq!(cfg.max_padding_size, 96);
        assert!(!cfg.enable_cover_ping);
    }
}
