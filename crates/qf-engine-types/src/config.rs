//! QuicFuscate Engine Configuration
//!
//! This module provides comprehensive configuration structures for the QuicFuscate engine.
//! All settings can be loaded from a TOML configuration file.
//!
//! # Example
//!
//! ```ignore
//! use qf_engine_types::EngineConfig;
//!
//! let config = EngineConfig::from_file("config/quicfuscate.toml")?;
//! config.validate()?;
//! ```

use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::{
    AeadPreference, AntiReplaySection, AuditConfig, CcAlgorithm, CircuitConfig, ConfigError,
    ConnectionConfig, CryptoConfig, EngineMode, EngineSection, FecSection,
    FingerprintRotationConfig, InterfaceConfig, LoggingConfig, OptimizationConfig,
    PacketProtectionMode, QKeyConfig, SecurityConfig, StealthMode, TelemetryConfig,
    TransportConfig,
};

/// Keys of release 0.6.1 that are gone because they had no use. A file that still
/// contains them has to start.
const REMOVED_KEYS: &[&str] = &[
    "nat_traversal",
    // Written by the admin panel up to 0.6.1.
    "adaptive_fec",
    "stealth.use_tls_cover",
    "stealth.max_padding_size",
    "fec.initial_mode",
    "fec.window_excellent",
    "fec.window_good",
    "fec.window_fair",
    "fec.window_poor",
    "fec.enable_partial",
    "fec.enable_pid",
    "circuit.hops.policy.enable_cover_ping",
];

/// Remove the key at `path` from a table, or from every table of an array.
fn remove_key(value: &mut toml::Value, path: &str) -> bool {
    match value {
        toml::Value::Array(entries) => {
            entries.iter_mut().fold(false, |found, entry| remove_key(entry, path) | found)
        }
        toml::Value::Table(table) => match path.split_once('.') {
            Some((name, rest)) => table.get_mut(name).is_some_and(|inner| remove_key(inner, rest)),
            None => table.remove(path).is_some(),
        },
        _ => false,
    }
}

/// The file without its removed keys, or `None` if it has none.
fn without_removed_keys(source: &str) -> Option<toml::Value> {
    let mut file = toml::Value::Table(source.parse().ok()?);
    let mut found = false;
    for key in REMOVED_KEYS {
        if remove_key(&mut file, key) {
            log::warn!("configuration key '{key}' no longer exists and is ignored; remove it");
            found = true;
        }
    }
    found.then_some(file)
}

/// Complete engine configuration aggregating all subsystems.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineConfig {
    /// Engine mode and lifecycle settings
    pub engine: EngineSection,
    /// Connection parameters (remote, TLS, streams)
    pub connection: ConnectionConfig,
    /// Canonical multi-hop client circuit. Absence preserves legacy one-hop configuration.
    pub circuit: Option<CircuitConfig>,
    /// Optional distinct circuit authenticated and serviced in parallel after the primary.
    pub alternate_circuit: Option<CircuitConfig>,
    /// Transport layer settings (CC, MTU, pacing)
    pub transport: TransportConfig,
    /// Cryptographic settings (AEAD, PQ)
    pub crypto: CryptoConfig,
    /// TUN interface settings
    pub interface: InterfaceConfig,
    /// Telemetry and metrics settings
    pub telemetry: TelemetryConfig,
    /// Logging configuration
    pub logging: LoggingConfig,
    /// Security audit persistence configuration
    pub audit: AuditConfig,
    /// Forward Error Correction settings
    #[serde(rename = "fec")]
    pub fec: FecSection,
    /// Stealth and obfuscation settings
    pub stealth: StealthSection,
    /// Fingerprint rotation settings
    pub fingerprint_rotation: FingerprintRotationConfig,
    /// Performance optimization settings
    pub optimization: OptimizationConfig,
    /// 0-RTT anti-replay protection settings
    pub anti_replay: AntiReplaySection,
    /// Security settings (kill switch, leak prevention)
    #[serde(default)]
    pub security: SecurityConfig,
}

impl EngineConfig {
    /// Load configuration from a TOML file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let contents =
            std::fs::read_to_string(path.as_ref()).map_err(|e| ConfigError::Io(e.to_string()))?;
        Self::from_toml(&contents)
    }

    /// Parse configuration from a TOML string.
    ///
    /// Normalization runs here so every parse path, including the runtime reload, sees a
    /// configuration whose relative defaults have been reconciled against the operator's values.
    pub fn from_toml(s: &str) -> Result<Self, ConfigError> {
        let mut config: Self = match toml::from_str(s) {
            Ok(config) => config,
            Err(error) => {
                let table =
                    without_removed_keys(s).ok_or_else(|| ConfigError::Parse(error.to_string()))?;
                table.try_into().map_err(|e: toml::de::Error| ConfigError::Parse(e.to_string()))?
            }
        };
        config.normalize();
        Ok(config)
    }

    /// Reconcile defaults that only make sense relative to another field.
    ///
    /// `pmtu_max_mtu` defaults to 1500 while `transport.mtu` is operator-configurable. Lowering
    /// the MTU to any ordinary value such as 1400 therefore left the DPLPMTUD probe ceiling above
    /// it, and validation rejected the whole configuration even though the operator had set
    /// nothing contradictory. A probe ceiling above the path MTU is meaningless, so it is lowered
    /// to match rather than treated as a conflict.
    ///
    /// Only downward adjustment happens here: a ceiling the operator explicitly set below the MTU
    /// is left alone, and an explicitly raised ceiling that still exceeds the MTU is clamped
    /// with a warning rather than silently accepted.
    pub fn normalize(&mut self) {
        let ceiling = self.transport.mtu.min(self.transport.max_udp_payload);
        if self.transport.pmtu_max_mtu > ceiling {
            log::warn!(
                "transport.pmtu_max_mtu {} exceeds the configured transport limits; lowering to {}",
                self.transport.pmtu_max_mtu,
                ceiling
            );
            self.transport.pmtu_max_mtu = ceiling;
        }
        if self.stealth.mode == StealthMode::Dynamic {
            let inert = self.stealth.written_shape_keys();
            if !inert.is_empty() {
                log::warn!(
                    "stealth.mode = \"dynamic\" owns the packet shape; these keys have no effect: {}",
                    inert.join(", ")
                );
            }
        }
    }

    /// Validate all configuration sections.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.engine.validate().map_err(ConfigError::Validation)?;
        self.connection.validate().map_err(|error| ConfigError::Validation(error.to_string()))?;
        self.transport.validate().map_err(|error| ConfigError::Validation(error.to_string()))?;
        if self.engine.mode == EngineMode::Server
            && (self.circuit.is_some()
                || self.alternate_circuit.is_some()
                || self.connection.outer_hop != crate::OuterHop::None)
        {
            return Err(ConfigError::Validation(
                "circuit, alternate_circuit, and outer_hop are client-only configuration sections"
                    .to_string(),
            ));
        }
        if self.connection.outer_hop != crate::OuterHop::None && self.circuit.is_some() {
            return Err(ConfigError::Validation(
                "connection.outer_hop wraps the direct UDP dial; it cannot be combined with an explicit circuit"
                    .to_string(),
            ));
        }
        if self.connection.outer_hop == crate::OuterHop::Masque
            && self.connection.qkey_token.is_none()
        {
            return Err(ConfigError::Validation(
                "connection.outer_hop = \"masque\" requires connection.qkey_token so the exit hop can authenticate"
                    .to_string(),
            ));
        }
        if let Some(circuit) = self.circuit.as_ref() {
            circuit
                .validate(self.transport.mtu.min(self.transport.max_udp_payload))
                .map_err(|error| ConfigError::Validation(error.to_string()))?;
            let legacy = ConnectionConfig::default();
            if self.connection.remote != legacy.remote
                || self.connection.sni != legacy.sni
                || self.connection.qkey_id.is_some()
                || self.connection.qkey_token.is_some()
            {
                return Err(ConfigError::Validation(
                    "circuit cannot be combined with legacy connection endpoint or QKey fields"
                        .to_string(),
                ));
            }
        }
        if let Some(alternate) = self.alternate_circuit.as_ref() {
            let primary = self.circuit.as_ref().ok_or_else(|| {
                ConfigError::Validation(
                    "alternate_circuit requires a canonical primary circuit".to_string(),
                )
            })?;
            alternate
                .validate(self.transport.mtu.min(self.transport.max_udp_payload))
                .map_err(|error| ConfigError::Validation(error.to_string()))?;
            if primary.max_parallel_circuits != 2 || alternate.max_parallel_circuits != 2 {
                return Err(ConfigError::Validation(
                    "primary and alternate circuits require max_parallel_circuits = 2".to_string(),
                ));
            }
            let primary_endpoints = primary
                .hops
                .iter()
                .map(|hop| {
                    hop.parsed_endpoint()
                        .map(|endpoint| (endpoint.host, endpoint.port))
                        .map_err(|error| ConfigError::Validation(error.to_string()))
                })
                .collect::<Result<std::collections::HashSet<_>, _>>()?;
            let primary_identities = primary
                .hops
                .iter()
                .map(|hop| hop.qkey_id.trim().to_ascii_lowercase())
                .collect::<std::collections::HashSet<_>>();
            let primary_token_references = primary
                .hops
                .iter()
                .map(|hop| hop.qkey_token_ref.trim())
                .collect::<std::collections::HashSet<_>>();
            for (index, hop) in alternate.hops.iter().enumerate() {
                let endpoint = hop
                    .parsed_endpoint()
                    .map_err(|error| ConfigError::Validation(error.to_string()))?;
                if primary_endpoints.contains(&(endpoint.host, endpoint.port)) {
                    return Err(ConfigError::Validation(format!(
                        "alternate_circuit.hops[{index}] reuses a primary endpoint"
                    )));
                }
                if primary_identities.contains(&hop.qkey_id.trim().to_ascii_lowercase()) {
                    return Err(ConfigError::Validation(format!(
                        "alternate_circuit.hops[{index}] reuses a primary QKey identity"
                    )));
                }
                if primary_token_references.contains(hop.qkey_token_ref.trim()) {
                    return Err(ConfigError::Validation(format!(
                        "alternate_circuit.hops[{index}] reuses a primary QKey token reference"
                    )));
                }
            }
        }
        self.crypto.validate().map_err(ConfigError::Validation)?;
        if self.crypto.packet_protection_mode == PacketProtectionMode::AdvancedRequired {
            // Stealth modes pin the standards-only wire baseline for the whole
            // connection; a required private upgrade would either violate that
            // contract or be silently weakened to standard protection.
            if matches!(
                self.stealth.mode,
                StealthMode::Stealth | StealthMode::StealthMax | StealthMode::Dynamic
            ) {
                return Err(ConfigError::Validation(
                    "crypto.packet_protection_mode = \"advanced-required\" conflicts with a stealth mode that pins standard packet protection; use off, manual, or performance"
                        .to_string(),
                ));
            }
            // Multi-hop paths never propagate the private policy onto hop
            // connections today; accepting the mode there would silently run
            // standard protection on every hop.
            if self.circuit.is_some()
                || self.alternate_circuit.is_some()
                || self.connection.outer_hop != crate::OuterHop::None
            {
                return Err(ConfigError::Validation(
                    "crypto.packet_protection_mode = \"advanced-required\" is not supported on circuit or outer_hop paths yet; it must not silently degrade to standard protection"
                        .to_string(),
                ));
            }
        }
        self.interface.validate().map_err(|error| ConfigError::Validation(error.to_string()))?;
        self.telemetry.validate().map_err(ConfigError::Validation)?;
        self.logging.validate().map_err(ConfigError::Validation)?;
        self.audit.validate().map_err(|error| ConfigError::Validation(error.to_string()))?;
        self.fec.validate().map_err(|error| ConfigError::Validation(error.to_string()))?;
        self.fingerprint_rotation.validate().map_err(ConfigError::Validation)?;
        self.optimization.validate().map_err(|error| ConfigError::Validation(error.to_string()))?;
        self.anti_replay.validate().map_err(ConfigError::Validation)?;
        self.stealth
            .to_runtime_config(&self.fingerprint_rotation)
            .map_err(|error| ConfigError::Validation(format!("stealth: {error}")))?;
        let early_data_requested = self.connection.enable_0rtt || self.transport.enable_early_data;
        if early_data_requested
            && self.engine.mode == EngineMode::Server
            && !self.anti_replay.enabled
        {
            return Err(ConfigError::Validation(
                "server 0-RTT requires anti_replay.enabled = true".to_string(),
            ));
        }
        Ok(())
    }

    /// Create a builder for programmatic configuration.
    pub fn builder() -> EngineConfigBuilder {
        EngineConfigBuilder::default()
    }
}

impl From<&EngineConfig> for QKeyConfig {
    fn from(config: &EngineConfig) -> Self {
        let stealth = match config.stealth.mode {
            StealthMode::Off => None,
            StealthMode::Performance => Some("performance"),
            StealthMode::Stealth => Some("stealth"),
            StealthMode::StealthMax => Some("Stealth MAX"),
            StealthMode::Manual => Some("manual"),
            StealthMode::Dynamic => Some("dynamic"),
        };
        let fec = match config.fec.mode {
            crate::FecMode::Off => None,
            crate::FecMode::Auto => Some("auto"),
        };

        let mut qkey = Self::new(&config.connection.remote, &config.connection.sni);
        if let Some(mode) = stealth {
            qkey = qkey.with_stealth(mode);
        }
        if let Some(mode) = fec {
            qkey = qkey.with_fec(mode);
        }
        qkey
    }
}

// ============================================================================
// STEALTH SECTION
// ============================================================================

/// Stealth configuration section.
///
/// `None` means the key is not written: the preset of `mode` decides. A written
/// key always wins over the preset, and a [`StealthFlags`] value over both.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct StealthSection {
    /// Stealth mode
    #[serde(skip_serializing_if = "StealthMode::is_default")]
    pub mode: StealthMode,
    /// The wire image `dynamic` freezes at connect (TODO-1059): `stealth`
    /// (default) keeps persona-trace padding, in-QUIC FEC and cover headers;
    /// `performance` selects the thin image. The keys listed in
    /// `written_shape_keys` are inert under `mode = "dynamic"` - the image
    /// preset owns the whole wire shape.
    pub dynamic_wire_image: Option<qf_stealth::DynamicWireImage>,
    /// Optional serialized `maybenot` machine for the wire-defense adapter
    /// (TODO-1061). `None` by default - no machine loads unless an operator
    /// pins one after simulator evidence. Not a shape key: stays effective
    /// under `mode = "dynamic"`.
    pub maybenot_machine: Option<String>,
    /// Enable uTLS/ClientHello persona spoofing. On by default, and effective
    /// only when mode is not Off.
    pub use_utls: Option<bool>,
    /// Removed wire behavior (TODO-1048): an SNI that differs from the hop's
    /// certificate name. The key stays parseable so existing files still load;
    /// setting it to `true` fails validation with a pointer to
    /// `reality_cover_targets`.
    pub enable_domain_fronting: Option<bool>,
    /// Enable HTTP/3 masquerading. `false` takes the QPACK headers along unless
    /// `use_qpack_headers` is written.
    pub enable_http3_masquerading: Option<bool>,
    /// Use QPACK headers
    pub use_qpack_headers: Option<bool>,
    /// Enable traffic padding
    pub enable_traffic_padding: Option<bool>,
    /// Enable timing obfuscation
    pub enable_timing_obfuscation: Option<bool>,
    /// Enable protocol mimicry. `true` switches on HTTP/3 masquerading, QPACK
    /// headers, except for those written themselves.
    pub enable_protocol_mimicry: Option<bool>,
    /// Enable DNS-over-HTTPS
    pub enable_doh: Option<bool>,
    /// DoH provider URL
    pub doh_provider: Option<String>,
    /// Addresses of the DoH server. Needed in the stealth modes for a server that is not
    /// one of the known public ones, because its name is never looked up.
    pub doh_addresses: Option<Vec<std::net::IpAddr>>,
    /// Padding strategy / wire shape (legacy spellings collapse onto the
    /// TODO-1052 shapes: `persona-trace` or `fixed-cell`).
    pub padding_strategy: Option<String>,
    /// Shared wire byte budget: stealth bytes (repairs + padding + cover)
    /// per second.
    pub wire_cap_bytes_per_sec: Option<u64>,
    /// Shared wire byte budget: stealth bytes in one drain burst.
    pub wire_cap_bytes_per_burst: Option<u64>,
    /// Deprecated alias for `reality_cover_targets` (TODO-1048): entries are
    /// treated as cover-target hostnames.
    pub fronting_domains: Option<Vec<String>>,
    /// Reality cover targets: `host` or `host:port` entries whose certificate
    /// the selected hop legitimately presents or relays. Probe traffic without
    /// a valid tunnel secret is relayed to these endpoints.
    pub reality_cover_targets: Option<Vec<String>>,
    /// Initial browser profile
    pub initial_browser: Option<String>,
    /// Initial OS profile
    pub initial_os: Option<String>,
    /// Normalize decoded server-side tunnel ingress to the selected OS profile.
    pub enable_network_fingerprint_normalization: Option<bool>,
    /// Suppress ICMP destination-unreachable traffic except PMTUD signals.
    pub suppress_icmp_unreachable: Option<bool>,
    /// Total size, in bytes, that every 1-RTT packet is padded to when
    /// `padding_strategy = "fixed-cell"`. Only valid with that strategy.
    pub normalize_target_size: Option<usize>,
}

/// Stealth settings given explicitly on the command line.
///
/// Empty values were not given and leave the file key, or else the mode preset,
/// in charge.
#[derive(Clone, Debug, Default)]
pub struct StealthFlags {
    /// `--profile`
    pub browser: Option<qf_stealth::BrowserProfile>,
    /// `--os`
    pub os: Option<qf_stealth::OsProfile>,
    /// `--profile-seq`
    pub profile_seq: Option<Vec<String>>,
    /// `--profile-interval`; 0 switches the rotation off.
    pub profile_interval_secs: Option<u64>,
    /// `--disable-doh`
    pub disable_doh: bool,
    /// `--doh-provider`
    pub doh_provider: Option<String>,
    /// `--disable-cover`
    pub disable_cover: bool,
    /// `--cover-target`
    pub cover_targets: Vec<String>,
    /// `--disable-http3`
    pub disable_http3: bool,
    /// `--no-utls`
    pub disable_utls: bool,
}

impl StealthFlags {
    /// Write the given flags over the file keys.
    pub fn apply(
        &self,
        stealth: &mut StealthSection,
        rotation: &mut FingerprintRotationConfig,
    ) -> Result<(), ConfigError> {
        if let Some(browser) = self.browser {
            stealth.initial_browser = Some(config_name(browser));
        }
        if let Some(os) = self.os {
            stealth.initial_os = Some(config_name(os));
        }
        match self.profile_interval_secs {
            Some(0) => rotation.enabled = Some(false),
            Some(interval) => rotation.interval_secs = Some(interval),
            None => {}
        }
        if let Some(sequence) = &self.profile_seq {
            let default_os = match stealth.initial_os.as_deref() {
                Some(os) => parse_persona_key("initial_os", os)?,
                None => stealth.preset().initial_os,
            };
            let profiles = sequence
                .iter()
                .map(|slot| qf_stealth::parse_fingerprint_profile_slot(slot, default_os))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| ConfigError::Validation(format!("--profile-seq: {error}")))?;
            let first = profiles.first().ok_or_else(|| {
                ConfigError::Validation("--profile-seq must contain at least one profile".into())
            })?;
            stealth.initial_browser = Some(config_name(first.browser));
            stealth.initial_os = Some(config_name(first.os));
            rotation.enabled =
                Some(profiles.len() > 1 && self.profile_interval_secs.is_some_and(|secs| secs > 0));
            rotation.mode = Some(qf_stealth::RotationMode::Slots);
            rotation.profile_slots = Some(
                profiles
                    .iter()
                    .map(|slot| format!("{}@{}", config_name(slot.browser), config_name(slot.os)))
                    .collect(),
            );
        }
        if self.disable_doh {
            stealth.enable_doh = Some(false);
        }
        if let Some(provider) = &self.doh_provider {
            stealth.doh_provider = Some(provider.clone());
        }
        if self.disable_cover || !self.cover_targets.is_empty() {
            stealth.fronting_domains = None;
            stealth.reality_cover_targets =
                Some(if self.disable_cover { Vec::new() } else { self.cover_targets.clone() });
        }
        if self.disable_http3 {
            stealth.enable_http3_masquerading = Some(false);
            stealth.use_qpack_headers = Some(false);
            stealth.enable_protocol_mimicry = Some(false);
            if stealth.mode == StealthMode::Dynamic {
                log::warn!("--disable-http3 has no effect with stealth.mode = \"dynamic\"");
            }
        }
        if self.disable_utls {
            stealth.use_utls = Some(false);
        }
        Ok(())
    }
}

/// The written stealth settings of a runtime that projects them more than once.
#[derive(Clone, Debug, Default)]
pub struct StealthSettings {
    /// `[stealth]`
    pub stealth: StealthSection,
    /// `[fingerprint_rotation]`
    pub fingerprint_rotation: FingerprintRotationConfig,
}

impl StealthSettings {
    /// Settings that name only a mode.
    pub fn for_mode(mode: StealthMode) -> Self {
        Self { stealth: StealthSection { mode, ..Default::default() }, ..Default::default() }
    }

    /// Project the settings of this mode.
    pub fn to_runtime_config(&self) -> Result<qf_stealth::StealthConfig, ConfigError> {
        self.stealth.to_runtime_config(&self.fingerprint_rotation)
    }

    /// Project another mode, as selected by a QKey. The written shape keys and
    /// the rotation tune the wire image of their own mode, so the other mode
    /// keeps its full preset image. All remaining written keys still win.
    pub fn to_runtime_config_for_mode(
        &self,
        mode: StealthMode,
    ) -> Result<qf_stealth::StealthConfig, ConfigError> {
        if mode == self.stealth.mode {
            return self.to_runtime_config();
        }
        StealthSection { mode, ..self.stealth.without_shape_keys() }
            .to_runtime_config(&FingerprintRotationConfig::default())
    }
}

fn config_name(value: impl std::fmt::Debug) -> String {
    format!("{value:?}").to_ascii_lowercase()
}

fn parse_persona_key<T: std::str::FromStr>(key: &str, value: &str) -> Result<T, ConfigError> {
    value.parse().map_err(|_| {
        ConfigError::Validation(format!("stealth.{key} has unsupported value '{value}'"))
    })
}

/// Replace a preset value if the key is written.
fn set<T>(target: &mut T, written: Option<T>) {
    if let Some(value) = written {
        *target = value;
    }
}

/// Smallest packet-normalize target that can carry a QUIC datagram.
///
/// Below the 1200-byte QUIC minimum the target could not hold a conformant packet, so padding to
/// it would be meaningless.
pub const MIN_NORMALIZE_TARGET_SIZE: usize = 1200;

/// Largest packet-normalize target, bounded by the maximum UDP payload.
pub const MAX_NORMALIZE_TARGET_SIZE: usize = 65_527;

impl StealthSection {
    /// Legacy and current padding-strategy spellings collapse onto the
    /// TODO-1052 wire shapes. `random`/`adaptive`/`browser*` map to
    /// `PersonaTrace`; `fixed`/`constant`/`*normalize*` map to `FixedCell`.
    /// In `off`/`performance` modes no ledger is installed, so a mapped
    /// shape there is inert.
    fn parse_wire_shape(value: &str) -> Option<qf_stealth::WireShape> {
        match value.trim().to_ascii_lowercase().as_str() {
            "random" | "1" | "adaptive" | "3" | "browser" | "browser_mimic" | "browser-mimic"
            | "browsermimic" | "mimic" | "4" | "persona-trace" | "persona_trace" | "trace" => {
                Some(qf_stealth::WireShape::PersonaTrace)
            }
            "fixed" | "constant" | "2" | "normalize" | "packet_normalize" | "packet-normalize"
            | "packetnormalize" | "5" | "fixed-cell" | "fixed_cell" | "cell" => {
                Some(qf_stealth::WireShape::FixedCell)
            }
            _ => None,
        }
    }

    /// Written keys that tune the packet shape of one mode. The frozen image of
    /// `dynamic` owns the whole shape, so they are inert there.
    fn written_shape_keys(&self) -> Vec<&'static str> {
        [
            ("enable_http3_masquerading", self.enable_http3_masquerading.is_some()),
            ("use_qpack_headers", self.use_qpack_headers.is_some()),
            ("enable_traffic_padding", self.enable_traffic_padding.is_some()),
            ("enable_timing_obfuscation", self.enable_timing_obfuscation.is_some()),
            ("enable_protocol_mimicry", self.enable_protocol_mimicry.is_some()),
            ("padding_strategy", self.padding_strategy.is_some()),
            ("normalize_target_size", self.normalize_target_size.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, written)| written.then_some(key))
        .collect()
    }

    fn without_shape_keys(&self) -> Self {
        Self {
            enable_http3_masquerading: None,
            use_qpack_headers: None,
            enable_traffic_padding: None,
            enable_timing_obfuscation: None,
            enable_protocol_mimicry: None,
            padding_strategy: None,
            normalize_target_size: None,
            ..self.clone()
        }
    }

    /// The unmodified preset of this mode.
    pub fn preset(&self) -> qf_stealth::StealthConfig {
        match self.mode {
            StealthMode::Off => qf_stealth::StealthConfig::off(),
            StealthMode::Performance => qf_stealth::StealthConfig::performance(),
            StealthMode::Stealth => qf_stealth::StealthConfig::stealth(),
            StealthMode::StealthMax => qf_stealth::StealthConfig::stealth_max(),
            StealthMode::Manual => qf_stealth::StealthConfig::manual(),
            StealthMode::Dynamic => qf_stealth::StealthConfig::dynamic_with_image(
                self.dynamic_wire_image.unwrap_or_default(),
            ),
        }
    }

    /// Written cover targets including the deprecated alias, or `None` when the
    /// mode preset decides.
    pub fn written_cover_targets(&self) -> Option<Vec<String>> {
        match (&self.reality_cover_targets, &self.fronting_domains) {
            (None, None) => None,
            (targets, alias) => {
                Some(targets.iter().chain(alias.iter()).flatten().cloned().collect())
            }
        }
    }

    /// Whether the client sends a persona ClientHello.
    pub fn uses_utls(&self) -> bool {
        self.mode != StealthMode::Off && self.use_utls.unwrap_or(true)
    }

    /// Project the section and the rotation policy into the runtime
    /// configuration: the mode preset, overridden by every written key.
    ///
    /// This is the only place where that precedence is implemented. Invalid
    /// string enums fail here instead of falling back to a preset value.
    pub fn to_runtime_config(
        &self,
        rotation: &FingerprintRotationConfig,
    ) -> Result<qf_stealth::StealthConfig, ConfigError> {
        rotation.validate().map_err(ConfigError::Validation)?;
        if self.enable_domain_fronting == Some(true) {
            return Err(ConfigError::Validation(
                "stealth.enable_domain_fronting was removed in TODO-1048: SNI must equal the certificate name of the hop; set stealth.reality_cover_targets to the Reality cover hosts instead"
                    .into(),
            ));
        }
        let mut runtime = self.preset();
        let written = if self.mode == StealthMode::Dynamic {
            self.without_shape_keys()
        } else {
            self.clone()
        };

        set(&mut runtime.enable_protocol_mimicry, written.enable_protocol_mimicry);
        if written.enable_protocol_mimicry == Some(true) {
            runtime.normalize_protocol_mimicry_bundle();
        }
        set(&mut runtime.enable_http3_masquerading, written.enable_http3_masquerading);
        runtime.use_qpack_headers &= runtime.enable_http3_masquerading;
        set(&mut runtime.use_qpack_headers, written.use_qpack_headers);
        set(&mut runtime.enable_traffic_padding, written.enable_traffic_padding);
        set(&mut runtime.enable_timing_obfuscation, written.enable_timing_obfuscation);
        set(
            &mut runtime.enable_network_fingerprint_normalization,
            written.enable_network_fingerprint_normalization,
        );
        set(&mut runtime.suppress_icmp_unreachable, written.suppress_icmp_unreachable);
        set(&mut runtime.enable_doh, written.enable_doh);
        set(&mut runtime.reality_cover_targets, written.written_cover_targets());
        set(&mut runtime.doh_provider, written.doh_provider);
        set(&mut runtime.doh_addresses, written.doh_addresses);
        set(&mut runtime.wire_cap_bytes_per_sec, written.wire_cap_bytes_per_sec);
        set(&mut runtime.wire_cap_bytes_per_burst, written.wire_cap_bytes_per_burst);
        runtime.maybenot_machine = written.maybenot_machine;

        if let Some(browser) = written.initial_browser.as_deref() {
            runtime.initial_browser = parse_persona_key("initial_browser", browser)?;
        }
        if let Some(os) = written.initial_os.as_deref() {
            runtime.initial_os = parse_persona_key("initial_os", os)?;
        }
        qf_stealth::FingerprintProfile::try_new(runtime.initial_browser, runtime.initial_os)
            .map_err(|error| {
                ConfigError::Validation(format!(
                    "stealth.initial_browser/initial_os has unsupported combination '{}@{}': {error}",
                    config_name(runtime.initial_browser),
                    config_name(runtime.initial_os)
                ))
            })?;

        if let Some(shape) = written.padding_strategy.as_deref() {
            runtime.wire_shape = Self::parse_wire_shape(shape).ok_or_else(|| {
                ConfigError::Validation(format!(
                    "stealth.padding_strategy has unsupported value '{shape}'"
                ))
            })?;
        }
        set(&mut runtime.normalize_target_size, written.normalize_target_size);
        if runtime.wire_shape == qf_stealth::WireShape::FixedCell {
            if runtime.normalize_target_size == 0 {
                return Err(ConfigError::Validation(
                    "stealth.padding_strategy=fixed-cell requires stealth.normalize_target_size"
                        .into(),
                ));
            }
            if !(MIN_NORMALIZE_TARGET_SIZE..=MAX_NORMALIZE_TARGET_SIZE)
                .contains(&runtime.normalize_target_size)
            {
                return Err(ConfigError::Validation(format!(
                    "stealth.normalize_target_size must be in {MIN_NORMALIZE_TARGET_SIZE}..={MAX_NORMALIZE_TARGET_SIZE}, got {}",
                    runtime.normalize_target_size
                )));
            }
        } else if written.normalize_target_size.is_some_and(|target| target != 0) {
            // A target with any other shape is a contradiction: it would never be applied, and
            // silently ignoring it is how a configuration comes to claim stealth it does not have.
            return Err(ConfigError::Validation(format!(
                "stealth.normalize_target_size is only valid with padding_strategy=fixed-cell, but the shape is '{}'",
                written.padding_strategy.as_deref().unwrap_or("persona-trace")
            )));
        }

        set(&mut runtime.enable_fingerprint_rotation, rotation.enabled);
        set(&mut runtime.fingerprint_rotation_interval, rotation.interval_secs);
        set(&mut runtime.fingerprint_rotation_mode, rotation.mode);
        let default_slots;
        let slots = match &rotation.profile_slots {
            Some(slots) => slots.as_slice(),
            None if runtime.fingerprint_rotation_mode == qf_stealth::RotationMode::Slots => {
                default_slots = qf_stealth::DEFAULT_PROFILE_SLOTS.map(str::to_string);
                &default_slots
            }
            None => &[],
        };
        runtime.fingerprint_rotation_profiles = slots
            .iter()
            .map(|slot| {
                qf_stealth::parse_fingerprint_profile_slot(slot, runtime.initial_os)
                    .map(|profile| (profile.browser, profile.os))
                    .map_err(|error| {
                        ConfigError::Validation(format!(
                            "fingerprint_rotation.profile_slots entry '{slot}': {error}"
                        ))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        runtime.validate().map_err(|error| {
            ConfigError::Validation(format!("stealth runtime projection: {error}"))
        })?;
        Ok(runtime)
    }
}

// ============================================================================
// BUILDER
// ============================================================================

/// Builder for programmatic configuration.
#[derive(Default)]
pub struct EngineConfigBuilder {
    config: EngineConfig,
}

impl EngineConfigBuilder {
    /// Set engine mode.
    pub fn mode(mut self, mode: EngineMode) -> Self {
        self.config.engine.mode = mode;
        self
    }

    /// Set remote address.
    pub fn remote(mut self, addr: impl Into<String>) -> Self {
        self.config.connection.remote = addr.into();
        self
    }

    /// Set local bind address.
    pub fn local(mut self, addr: impl Into<String>) -> Self {
        self.config.connection.local = addr.into();
        self
    }

    /// Enable/disable peer verification.
    pub fn verify_peer(mut self, verify: bool) -> Self {
        self.config.connection.verify_peer = verify;
        self
    }

    /// Set stealth mode.
    pub fn stealth_mode(mut self, mode: StealthMode) -> Self {
        self.config.stealth.mode = mode;
        self
    }

    /// Set AEAD preference.
    pub fn aead_preference(mut self, pref: AeadPreference) -> Self {
        self.config.crypto.aead_preference = pref;
        self
    }

    /// Set congestion control algorithm.
    pub fn cc_algorithm(mut self, cc: CcAlgorithm) -> Self {
        self.config.transport.cc_algorithm = cc;
        self
    }

    /// Build the configuration.
    pub fn build(self) -> Result<EngineConfig, ConfigError> {
        self.config.validate()?;
        Ok(self.config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientTunnelIpv4, ClientTunnelIpv6, InterfaceType, LoggingMode, MemoryLockFailurePolicy,
        PacketProtectionMode, PrivateAeadFamily, QuicVersion, RotationMode,
    };
    use std::path::PathBuf;

    #[test]
    fn test_default_config() {
        let config = EngineConfig::default();
        assert_eq!(config.engine.mode, EngineMode::Client);
        assert_eq!(config.transport.quic_versions, [QuicVersion::V2, QuicVersion::V1]);
        assert_eq!(config.transport.cc_algorithm, CcAlgorithm::Bbr3);
        assert_eq!(config.crypto.aead_preference, AeadPreference::Auto);
        assert_eq!(config.crypto.packet_protection_mode, PacketProtectionMode::Standard);
        let stealth =
            config.stealth.to_runtime_config(&config.fingerprint_rotation).expect("projection");
        assert!(stealth.enable_network_fingerprint_normalization);
        assert!(!stealth.suppress_icmp_unreachable);
    }

    const MODES: [StealthMode; 6] = [
        StealthMode::Off,
        StealthMode::Performance,
        StealthMode::Stealth,
        StealthMode::StealthMax,
        StealthMode::Manual,
        StealthMode::Dynamic,
    ];

    fn preset_of(mode: StealthMode) -> qf_stealth::StealthConfig {
        StealthSettings::for_mode(mode).stealth.preset()
    }

    fn project(source: &str) -> Result<qf_stealth::StealthConfig, ConfigError> {
        let config = EngineConfig::from_toml(source)?;
        config.stealth.to_runtime_config(&config.fingerprint_rotation)
    }

    #[test]
    fn a_mode_name_alone_is_the_full_preset() {
        for (mode, runtime_mode) in MODES.into_iter().zip([
            qf_stealth::StealthMode::Off,
            qf_stealth::StealthMode::Performance,
            qf_stealth::StealthMode::Stealth,
            qf_stealth::StealthMode::StealthMax,
            qf_stealth::StealthMode::Manual,
            qf_stealth::StealthMode::Dynamic,
        ]) {
            let source = format!("[stealth]\nmode = \"{}\"\n", mode.as_str());
            EngineConfig::from_toml(&source)
                .and_then(|config| config.validate())
                .unwrap_or_else(|error| panic!("{mode:?} alone must be valid: {error}"));
            assert_eq!(
                project(&source).expect("projection"),
                qf_stealth::StealthConfig::from_mode(runtime_mode),
                "{mode:?}"
            );
        }
        let thin =
            project("[stealth]\ndynamic_wire_image = \"performance\"\n").expect("thin image");
        assert_eq!(
            thin,
            qf_stealth::StealthConfig::dynamic_with_image(
                qf_stealth::DynamicWireImage::Performance
            )
        );
    }

    /// Every key, alone and in both directions, in every mode. A key changes the
    /// preset in exactly its own field, or the configuration is rejected.
    #[test]
    fn a_written_key_changes_only_itself() {
        type Change = fn(&mut qf_stealth::StealthConfig);
        // (section, key and value, shape key, change)
        let keys: &[(&str, &str, bool, Change)] = &[
            // QPACK persona headers need HTTP/3, so they follow it down.
            ("stealth", "enable_http3_masquerading = false", true, |c| {
                c.enable_http3_masquerading = false;
                c.use_qpack_headers = false;
            }),
            ("stealth", "enable_http3_masquerading = true", true, |c| {
                c.enable_http3_masquerading = true
            }),
            ("stealth", "use_qpack_headers = false", true, |c| c.use_qpack_headers = false),
            ("stealth", "use_qpack_headers = true", true, |c| c.use_qpack_headers = true),
            ("stealth", "enable_traffic_padding = false", true, |c| {
                c.enable_traffic_padding = false
            }),
            ("stealth", "enable_traffic_padding = true", true, |c| c.enable_traffic_padding = true),
            ("stealth", "enable_timing_obfuscation = false", true, |c| {
                c.enable_timing_obfuscation = false
            }),
            ("stealth", "enable_timing_obfuscation = true", true, |c| {
                c.enable_timing_obfuscation = true
            }),
            ("stealth", "enable_protocol_mimicry = false", true, |c| {
                c.enable_protocol_mimicry = false
            }),
            // The documented bundle key.
            ("stealth", "enable_protocol_mimicry = true", true, |c| {
                c.enable_protocol_mimicry = true;
                c.enable_http3_masquerading = true;
                c.use_qpack_headers = true;
            }),
            ("stealth", "enable_doh = false", false, |c| c.enable_doh = false),
            ("stealth", "enable_doh = true", false, |c| c.enable_doh = true),
            ("stealth", "doh_addresses = [\"192.0.2.1\"]", false, |c| {
                c.doh_addresses = vec!["192.0.2.1".parse().unwrap()]
            }),
            ("stealth", "doh_provider = \"https://doh.example/q\"", false, |c| {
                c.doh_provider = "https://doh.example/q".to_string()
            }),
            ("stealth", "reality_cover_targets = []", false, |c| c.reality_cover_targets.clear()),
            ("stealth", "reality_cover_targets = [\"cover.example\"]", false, |c| {
                c.reality_cover_targets = vec!["cover.example".to_string()]
            }),
            ("stealth", "fronting_domains = [\"cover.example\"]", false, |c| {
                c.reality_cover_targets = vec!["cover.example".to_string()]
            }),
            ("stealth", "initial_browser = \"edge\"", false, |c| {
                c.initial_browser = qf_stealth::BrowserProfile::Edge
            }),
            ("stealth", "initial_os = \"linux\"", false, |c| {
                c.initial_os = qf_stealth::OsProfile::Linux
            }),
            ("stealth", "enable_network_fingerprint_normalization = false", false, |c| {
                c.enable_network_fingerprint_normalization = false
            }),
            ("stealth", "enable_network_fingerprint_normalization = true", false, |c| {
                c.enable_network_fingerprint_normalization = true
            }),
            ("stealth", "suppress_icmp_unreachable = false", false, |c| {
                c.suppress_icmp_unreachable = false
            }),
            ("stealth", "suppress_icmp_unreachable = true", false, |c| {
                c.suppress_icmp_unreachable = true
            }),
            ("stealth", "wire_cap_bytes_per_sec = 1234", false, |c| {
                c.wire_cap_bytes_per_sec = 1234
            }),
            ("stealth", "wire_cap_bytes_per_burst = 1234", false, |c| {
                c.wire_cap_bytes_per_burst = 1234
            }),
            ("stealth", "maybenot_machine = \"machine\"", false, |c| {
                c.maybenot_machine = Some("machine".to_string())
            }),
            ("fingerprint_rotation", "enabled = false", false, |c| {
                c.enable_fingerprint_rotation = false
            }),
            ("fingerprint_rotation", "enabled = true", false, |c| {
                c.enable_fingerprint_rotation = true
            }),
            ("fingerprint_rotation", "interval_secs = 77", false, |c| {
                c.fingerprint_rotation_interval = 77
            }),
            ("fingerprint_rotation", "mode = \"all\"", false, |c| {
                c.fingerprint_rotation_mode = RotationMode::All
            }),
            ("fingerprint_rotation", "profile_slots = [\"edge@windows\"]", false, |c| {
                c.fingerprint_rotation_profiles =
                    vec![(qf_stealth::BrowserProfile::Edge, qf_stealth::OsProfile::Windows)]
            }),
        ];

        let mut rejected = Vec::new();
        for mode in MODES {
            for (section, line, shape_key, change) in keys {
                let mut source = format!("[stealth]\nmode = \"{}\"\n", mode.as_str());
                if *section != "stealth" {
                    source.push_str(&format!("[{section}]\n"));
                }
                source.push_str(line);
                let mut expected = preset_of(mode);
                if !(*shape_key && mode == StealthMode::Dynamic) {
                    change(&mut expected);
                }
                match project(&source) {
                    Ok(runtime) => assert_eq!(runtime, expected, "{mode:?}: {line}"),
                    Err(_) => rejected.push((mode, *line)),
                }
            }
        }
        assert_eq!(
            rejected,
            [
                (StealthMode::Off, "enable_http3_masquerading = true"),
                (StealthMode::Off, "use_qpack_headers = true"),
                (StealthMode::Off, "enable_traffic_padding = true"),
                (StealthMode::Off, "enable_timing_obfuscation = true"),
                (StealthMode::Off, "enable_protocol_mimicry = true"),
                (StealthMode::Performance, "enable_traffic_padding = true"),
                (StealthMode::Performance, "enable_timing_obfuscation = true"),
                (StealthMode::Manual, "use_qpack_headers = true"),
            ],
            "only contradictions of the mode itself may be rejected"
        );
    }

    #[test]
    fn a_shape_key_uses_the_remaining_preset_and_keys_win_over_the_mimicry_bundle() {
        // The preset of `Stealth MAX` carries the target that `fixed-cell` needs.
        let fixed =
            project("[stealth]\nmode = \"Stealth MAX\"\npadding_strategy = \"fixed-cell\"\n")
                .expect("fixed cell with the preset target");
        assert_eq!(fixed.wire_shape, qf_stealth::WireShape::FixedCell);
        assert_eq!(fixed.normalize_target_size, 1200);

        let mixed = project(
            "[stealth]\nmode = \"manual\"\nenable_protocol_mimicry = true\nuse_qpack_headers = false\n",
        )
        .expect("bundle with an exception");
        assert!(mixed.enable_http3_masquerading && !mixed.use_qpack_headers);
    }

    #[test]
    fn default_rotation_slots_apply_only_to_slots_mode() {
        let slots = project("[fingerprint_rotation]\nenabled = true\nmode = \"slots\"\n")
            .expect("slots mode without a list");
        assert_eq!(slots.rotation_profile_slots().len(), qf_stealth::DEFAULT_PROFILE_SLOTS.len());
        assert!(project("[fingerprint_rotation]\nenabled = true\n")
            .expect("fixed rotation")
            .rotation_profile_slots()
            .is_empty());
    }

    /// Flag over file over preset, for each setting that exists in all three.
    #[test]
    fn a_flag_wins_over_the_file_and_the_file_over_the_preset() {
        use qf_stealth::{BrowserProfile, OsProfile};
        let persona =
            |c: &qf_stealth::StealthConfig| format!("{:?}@{:?}", c.initial_browser, c.initial_os);
        let doh = |c: &qf_stealth::StealthConfig| c.enable_doh.to_string();
        let provider = |c: &qf_stealth::StealthConfig| c.doh_provider.clone();
        let cover = |c: &qf_stealth::StealthConfig| c.reality_cover_targets.join(",");
        let http3 = |c: &qf_stealth::StealthConfig| c.enable_http3_masquerading.to_string();
        type Read<'a> = &'a dyn Fn(&qf_stealth::StealthConfig) -> String;
        let cases: [(&str, StealthFlags, Read<'_>, &str, &str); 7] = [
            (
                "initial_browser = \"firefox\"\ninitial_os = \"linux\"",
                StealthFlags {
                    browser: Some(BrowserProfile::Safari),
                    os: Some(OsProfile::MacOS),
                    ..Default::default()
                },
                &persona,
                "Firefox@Linux",
                "Safari@MacOS",
            ),
            (
                "initial_browser = \"firefox\"\ninitial_os = \"linux\"",
                StealthFlags { browser: Some(BrowserProfile::Chrome), ..Default::default() },
                &persona,
                "Firefox@Linux",
                "Chrome@Linux",
            ),
            (
                "enable_doh = true",
                StealthFlags { disable_doh: true, ..Default::default() },
                &doh,
                "true",
                "false",
            ),
            (
                "doh_provider = \"https://file.example/q\"",
                StealthFlags {
                    doh_provider: Some("https://flag.example/q".to_string()),
                    ..Default::default()
                },
                &provider,
                "https://file.example/q",
                "https://flag.example/q",
            ),
            (
                "reality_cover_targets = [\"file.example\"]\nfronting_domains = [\"alias.example\"]",
                StealthFlags {
                    cover_targets: vec!["flag.example".to_string()],
                    ..Default::default()
                },
                &cover,
                "file.example,alias.example",
                "flag.example",
            ),
            (
                "reality_cover_targets = [\"file.example\"]\nfronting_domains = [\"alias.example\"]",
                StealthFlags { disable_cover: true, ..Default::default() },
                &cover,
                "file.example,alias.example",
                "",
            ),
            (
                "enable_http3_masquerading = true",
                StealthFlags { disable_http3: true, ..Default::default() },
                &http3,
                "true",
                "false",
            ),
        ];
        for (keys, flags, read, from_file, from_flag) in cases {
            let source = format!("[stealth]\nmode = \"Stealth MAX\"\n{keys}\n");
            let mut config = EngineConfig::from_toml(&source).expect("parse");
            assert_eq!(read(&project(&source).expect("file")), from_file, "{keys}");

            StealthFlags::default()
                .apply(&mut config.stealth, &mut config.fingerprint_rotation)
                .expect("no flags");
            let unchanged = config.stealth.to_runtime_config(&config.fingerprint_rotation);
            assert_eq!(unchanged.expect("no flags"), project(&source).expect("file"), "{keys}");

            flags.apply(&mut config.stealth, &mut config.fingerprint_rotation).expect("flags");
            let runtime =
                config.stealth.to_runtime_config(&config.fingerprint_rotation).expect("flags");
            assert_eq!(read(&runtime), from_flag, "{keys}");
        }
    }

    #[test]
    fn a_profile_sequence_replaces_persona_and_rotation() {
        let apply = |file: &str, sequence: &[&str], interval| {
            let mut config = EngineConfig::from_toml(file).expect("parse");
            StealthFlags {
                profile_seq: Some(sequence.iter().map(|slot| slot.to_string()).collect()),
                profile_interval_secs: interval,
                ..Default::default()
            }
            .apply(&mut config.stealth, &mut config.fingerprint_rotation)?;
            config.stealth.to_runtime_config(&config.fingerprint_rotation)
        };
        let persona = |browser, os| (browser, os);
        use qf_stealth::{BrowserProfile::*, OsProfile::*};

        let file = "[stealth]\ninitial_os = \"linux\"\n";
        let rotating = apply(file, &["firefox", "safari@macos"], Some(60)).expect("sequence");
        assert_eq!((rotating.initial_browser, rotating.initial_os), persona(Firefox, Linux));
        assert_eq!(
            rotating.rotation_profile_slots(),
            [persona(Firefox, Linux), persona(Safari, MacOS)]
        );
        assert_eq!(rotating.fingerprint_rotation_interval, 60);

        for interval in [None, Some(0)] {
            let fixed = apply(file, &["firefox", "safari@macos"], interval).expect("no interval");
            assert_eq!((fixed.initial_browser, fixed.initial_os), persona(Firefox, Linux));
            assert_eq!(fixed.runtime_profiles().len(), 1);
        }

        for invalid in ["chrome:windows", "chrome@windows@linux", "safari@windows"] {
            let error = apply("", &["firefox@linux", invalid], Some(60))
                .expect_err("an invalid slot must fail the whole sequence");
            assert!(error.to_string().contains(invalid), "{error}");
        }
        assert!(apply("", &[], Some(60)).is_err(), "an empty sequence names no persona");
    }

    /// A QKey selects a whole mode, whatever mode and shape keys the server has.
    #[test]
    fn another_mode_projects_its_full_image_and_keeps_the_remaining_keys() {
        for own_mode in MODES {
            let mut settings = StealthSettings::for_mode(own_mode);
            settings.stealth.enable_protocol_mimicry = Some(false);
            settings.stealth.suppress_icmp_unreachable = Some(true);
            settings.fingerprint_rotation.enabled = Some(false);
            for mode in MODES.into_iter().filter(|mode| *mode != own_mode) {
                let mut expected = preset_of(mode);
                expected.suppress_icmp_unreachable = true;
                assert_eq!(
                    settings.to_runtime_config_for_mode(mode).expect("projection"),
                    expected,
                    "{own_mode:?} -> {mode:?}"
                );
            }
            let own = settings.to_runtime_config_for_mode(own_mode).expect("own mode");
            assert_eq!(own, settings.to_runtime_config().expect("own mode"));
        }
    }

    #[test]
    fn saving_a_loaded_file_adds_no_preset_keys() {
        for source in [
            "",
            "[stealth]\nmode = \"Stealth MAX\"\n",
            "[stealth]\nmode = \"stealth\"\nenable_doh = false\nreality_cover_targets = []\n[fingerprint_rotation]\nenabled = true\n",
        ] {
            let written: toml::Table = source.parse().expect("source table");
            let config = EngineConfig::from_toml(source).expect("load");
            let saved = toml::to_string(&config).expect("save");
            let table: toml::Table = saved.parse().expect("saved table");
            for section in ["stealth", "fingerprint_rotation"] {
                let keys = |table: &toml::Table| table.get(section).cloned().unwrap_or(toml::Table::new().into());
                assert_eq!(keys(&table), keys(&written), "[{section}] of {source:?}");
            }
            assert_eq!(
                project(&saved).expect("reload"),
                project(source).expect("load"),
                "{source:?}"
            );
        }
    }

    #[test]
    fn qkey_projection_preserves_connection_and_active_modes() {
        let mut config = EngineConfig::default();
        config.connection.remote = "198.51.100.7:443".to_string();
        config.connection.sni = "vpn.example.com".to_string();
        config.stealth.mode = StealthMode::StealthMax;
        config.fec.mode = crate::FecMode::Auto;

        let qkey = QKeyConfig::from(&config);
        assert_eq!(qkey.remote, config.connection.remote);
        assert_eq!(qkey.sni, config.connection.sni);
        assert_eq!(qkey.stealth.as_deref(), Some("Stealth MAX"));
        assert_eq!(qkey.fec.as_deref(), Some("auto"));
        assert!(qkey.validate());

        config.stealth.mode = StealthMode::Off;
        config.fec.mode = crate::FecMode::Off;
        let disabled = QKeyConfig::from(&config);
        assert_eq!(disabled.stealth, None);
        assert_eq!(disabled.fec, None);
        assert!(disabled.validate());
    }

    #[test]
    fn interface_validation_rejects_legacy_non_tun_types() {
        for (interface_type, expected_fragment) in [
            (InterfaceType::Xdp, "AF_XDP was removed"),
            (InterfaceType::Tap, "only \"tun\" is supported"),
            (InterfaceType::RawSocket, "only \"tun\" is supported"),
        ] {
            let interface = InterfaceConfig { interface_type, ..InterfaceConfig::default() };
            let error =
                interface.validate().expect_err("legacy non-TUN interface types must fail closed");
            assert!(
                error.to_string().contains(expected_fragment),
                "unexpected validation error for {interface_type:?}: {error}"
            );
        }
    }

    #[test]
    fn interface_schema_removes_xdp_fields_and_rejects_legacy_input() {
        let encoded = toml::to_string(&EngineConfig::default()).expect("serialize default config");
        assert!(!encoded.contains("xdp_mode"));
        assert!(!encoded.contains("xdp_flags"));

        let error = EngineConfig::from_toml(
            "[interface]\nxdp_mode = \"skb\"\nxdp_flags = [\"update_if_noexist\"]\n",
        )
        .expect_err("removed XDP fields must not remain accepted by the schema");
        assert!(error.to_string().contains("xdp_mode"));

        let config = EngineConfig::from_toml("[interface]\ntype = \"xdp\"\n")
            .expect("legacy XDP type remains parseable for an explicit validation error");
        let error =
            config.validate().expect_err("legacy XDP type must fail closed during validation");
        assert!(error.to_string().contains("AF_XDP was removed"));
    }

    #[test]
    fn network_fingerprint_policy_roundtrips_through_engine_toml() {
        let config = EngineConfig::from_toml(
            r#"
[stealth]
enable_network_fingerprint_normalization = false
suppress_icmp_unreachable = true
"#,
        )
        .unwrap();
        assert_eq!(config.stealth.enable_network_fingerprint_normalization, Some(false));
        assert_eq!(config.stealth.suppress_icmp_unreachable, Some(true));

        let encoded = toml::to_string(&config).unwrap();
        let decoded = EngineConfig::from_toml(&encoded).unwrap();
        assert_eq!(decoded.stealth.enable_network_fingerprint_normalization, Some(false));
        assert_eq!(decoded.stealth.suppress_icmp_unreachable, Some(true));
    }

    /// An ordinary lowered MTU must not be rejected because a relative default outgrew it.
    ///
    /// `pmtu_max_mtu` defaults to 1500 while `transport.mtu` is operator-configurable, so setting
    /// `mtu = 1400`, a completely normal value, left the DPLPMTUD probe ceiling above the MTU and
    /// validation rejected the whole configuration even though nothing contradictory was set.
    #[test]
    fn lowering_transport_mtu_alone_produces_a_valid_configuration() {
        let config = EngineConfig::from_toml("[transport]\nmtu = 1400\n")
            .expect("a lowered MTU alone must parse");
        assert_eq!(
            config.transport.pmtu_max_mtu, 1400,
            "the probe ceiling must follow the configured MTU, not stay at its default"
        );
        config.validate().expect("a lowered MTU alone must validate");

        // max_udp_payload participates in the same ceiling.
        let config = EngineConfig::from_toml("[transport]\nmtu = 1400\nmax_udp_payload = 1300\n")
            .expect("parse");
        assert_eq!(config.transport.pmtu_max_mtu, 1300, "the lower of the two limits wins");
        config.validate().expect("validate");

        // A ceiling the operator deliberately set below the MTU is left alone.
        let config = EngineConfig::from_toml("[transport]\nmtu = 1400\npmtu_max_mtu = 1350\n")
            .expect("parse");
        assert_eq!(config.transport.pmtu_max_mtu, 1350, "an explicit lower ceiling is preserved");
        config.validate().expect("validate");
    }

    /// Validation errors must name the configuration key they are about.
    #[test]
    fn transport_mtu_floor_error_names_the_key() {
        let error = EngineConfig::from_toml("[transport]\nmtu = 100\n")
            .expect("parse succeeds; validation is the gate")
            .validate()
            .expect_err("an MTU below the floor must fail");
        let text = error.to_string().to_ascii_lowercase();
        assert!(
            text.contains("transport.mtu"),
            "an operator cannot act on an error that does not name the key: {error}"
        );
        assert!(text.contains("1200"), "the error must state the floor: {error}");
    }

    /// Selecting packet normalization must produce a working configuration, not an error.
    ///
    /// `stealth.normalize_target_size` did not exist in this schema, so `padding_strategy =
    /// "normalize"` always failed validation with a message that named the missing field. The
    /// strategy was visible and selectable but unusable, and any path that skipped this validation
    /// would have emitted ordinary variable-sized packets while the configuration claimed
    /// normalization.
    #[test]
    fn packet_normalize_requires_and_propagates_a_bounded_target_size() {
        let config = EngineConfig::from_toml(
            "[stealth]\nmode = \"stealth\"\npadding_strategy = \"normalize\"\nnormalize_target_size = 1350\n",
        )
        .expect("parse");
        config.validate().expect("a normalize configuration with a target must validate");

        let runtime = config
            .stealth
            .to_runtime_config(&FingerprintRotationConfig::default())
            .expect("runtime stealth config");
        assert_eq!(
            runtime.wire_shape,
            qf_stealth::WireShape::FixedCell,
            "the legacy normalize spelling must map to the fixed-cell shape"
        );
        assert_eq!(
            runtime.normalize_target_size, 1350,
            "the target must reach the runtime config, otherwise normalization is a no-op"
        );
    }

    /// Missing, undersized, and oversized targets each fail closed with a named key.
    #[test]
    fn packet_normalize_rejects_missing_and_out_of_range_targets() {
        let missing = EngineConfig::from_toml(
            "[stealth]\nmode = \"stealth\"\npadding_strategy = \"normalize\"\n",
        )
        .expect("parse")
        .stealth
        .to_runtime_config(&FingerprintRotationConfig::default())
        .expect_err("normalize without a target must fail");
        assert!(
            missing.to_string().contains("stealth.normalize_target_size"),
            "the error must name the key an operator has to set: {missing}"
        );

        for target in [1usize, MIN_NORMALIZE_TARGET_SIZE - 1, MAX_NORMALIZE_TARGET_SIZE + 1] {
            let error = EngineConfig::from_toml(&format!(
                "[stealth]\nmode = \"stealth\"\npadding_strategy = \"normalize\"\nnormalize_target_size = {target}\n"
            ))
            .expect("parse")
            .stealth
            .to_runtime_config(&FingerprintRotationConfig::default())
            .expect_err("an out-of-range target must fail");
            assert!(
                error.to_string().contains("normalize_target_size"),
                "the error must name the key for target {target}: {error}"
            );
        }

        // The exact bounds are accepted.
        for target in [MIN_NORMALIZE_TARGET_SIZE, MAX_NORMALIZE_TARGET_SIZE] {
            EngineConfig::from_toml(&format!(
                "[stealth]\nmode = \"stealth\"\npadding_strategy = \"normalize\"\nnormalize_target_size = {target}\n"
            ))
            .expect("parse")
            .stealth
            .to_runtime_config(&FingerprintRotationConfig::default())
            .map_err(|error| panic!("boundary target {target} must be accepted: {error}"))
            .ok();
        }
    }

    /// A target set alongside any other strategy is a contradiction, not a harmless leftover.
    #[test]
    fn a_normalize_target_with_another_strategy_is_rejected() {
        let error = EngineConfig::from_toml(
            "[stealth]\nmode = \"stealth\"\npadding_strategy = \"adaptive\"\nnormalize_target_size = 1350\n",
        )
        .expect("parse")
        .stealth
        .to_runtime_config(&FingerprintRotationConfig::default())
        .expect_err("a target without the normalize strategy must fail");
        assert!(
            error.to_string().contains("only valid with padding_strategy=fixed-cell"),
            "silently ignoring the target is how a configuration claims stealth it lacks: {error}"
        );

        // Other strategies without a target remain unaffected.
        EngineConfig::from_toml("[stealth]\nmode = \"stealth\"\npadding_strategy = \"adaptive\"\n")
            .expect("parse")
            .stealth
            .to_runtime_config(&FingerprintRotationConfig::default())
            .map_err(|error| panic!("an ordinary strategy must still work: {error}"))
            .ok();
    }

    #[test]
    fn transport_rejects_empty_or_duplicate_quic_versions() {
        let mut transport = TransportConfig::default();
        transport.quic_versions.clear();
        assert!(transport.validate().is_err());
        transport.quic_versions = vec![QuicVersion::V2, QuicVersion::V2];
        assert!(transport.validate().is_err());
    }

    #[test]
    fn transport_cc_config_roundtrips_canonical_algorithms(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for (name, algorithm) in [
            ("reno", CcAlgorithm::Reno),
            ("cubic", CcAlgorithm::Cubic),
            ("bbr2", CcAlgorithm::Bbr2),
            ("bbr3", CcAlgorithm::Bbr3),
        ] {
            let source = format!("[transport]\ncc_algorithm = \"{name}\"\n");
            let config = EngineConfig::from_toml(&source)?;
            assert_eq!(config.transport.cc_algorithm, algorithm);

            let encoded = toml::to_string(&config)?;
            let decoded = EngineConfig::from_toml(&encoded)?;
            assert_eq!(decoded.transport.cc_algorithm, algorithm);
        }
        Ok(())
    }

    #[test]
    fn test_builder() {
        let config = EngineConfig::builder()
            .mode(EngineMode::Server)
            .remote("0.0.0.0:4433")
            .stealth_mode(StealthMode::StealthMax)
            .build()
            .unwrap();

        assert_eq!(config.engine.mode, EngineMode::Server);
        assert_eq!(config.stealth.mode, StealthMode::StealthMax);
    }

    #[test]
    fn test_validation_fails_empty_remote() {
        let mut config = EngineConfig::default();
        config.connection.remote = String::new();
        assert!(config.validate().is_err());
    }

    #[test]
    fn migration_policy_toml_roundtrip_and_bounds() {
        let mut config = EngineConfig::default();
        config.connection.migration_cwnd_reduction_factor = 0.25;
        config.connection.migration_cooldown_ms = 0;
        config.connection.migration_probe_target =
            qf_transport_recovery::MigrationProbeTarget::ReducedWindow;
        config.validate().unwrap();

        let encoded = toml::to_string(&config).unwrap();
        let decoded = EngineConfig::from_toml(&encoded).unwrap();
        assert_eq!(decoded.connection.migration_cwnd_reduction_factor, 0.25);
        assert_eq!(decoded.connection.migration_cooldown_ms, 0);
        assert_eq!(
            decoded.connection.migration_probe_target,
            qf_transport_recovery::MigrationProbeTarget::ReducedWindow
        );

        config.connection.migration_cwnd_reduction_factor = 1.01;
        assert!(config.validate().is_err());
        config.connection.migration_cwnd_reduction_factor = 0.5;
        config.connection.migration_cooldown_ms = 60_001;
        assert!(config.validate().is_err());
    }

    #[test]
    fn logging_configuration_rejects_invalid_levels_and_file_bounds() {
        let mut config = EngineConfig::default();
        config.logging.level = "loud".to_string();
        assert!(config.validate().is_err());

        config.logging.level = "info".to_string();
        config.logging.log_to_file = true;
        config.logging.log_file_path.clear();
        assert!(config.validate().is_err());

        config.logging.log_file_path = "runtime.log".to_string();
        config.logging.max_file_size_bytes = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn audit_configuration_enforces_shared_audit_option_bounds() {
        use qf_audit::{
            MAX_AUDIT_FLUSH_TIMEOUT_MS, MAX_AUDIT_QUEUE_CAPACITY, MAX_AUDIT_SEGMENTS,
            MAX_AUDIT_SEGMENT_BYTES,
        };

        let mut config = EngineConfig::default();
        config.audit.queue_capacity = 0;
        assert!(config.validate().is_err());

        config.audit.queue_capacity = MAX_AUDIT_QUEUE_CAPACITY;
        assert!(config.validate().is_ok());
        config.audit.queue_capacity = MAX_AUDIT_QUEUE_CAPACITY + 1;
        assert!(config.validate().is_err());

        config.audit.queue_capacity = 1;
        config.audit.max_segment_bytes = 0;
        assert!(config.validate().is_err());

        config.audit.max_segment_bytes = MAX_AUDIT_SEGMENT_BYTES;
        assert!(config.validate().is_ok());
        config.audit.max_segment_bytes = MAX_AUDIT_SEGMENT_BYTES + 1;
        assert!(config.validate().is_err());

        config.audit.max_segment_bytes = 1;
        config.audit.max_segments = 0;
        assert!(config.validate().is_err());

        config.audit.max_segments = MAX_AUDIT_SEGMENTS;
        assert!(config.validate().is_ok());
        config.audit.max_segments = MAX_AUDIT_SEGMENTS + 1;
        assert!(config.validate().is_err());

        config.audit.max_segments = 1;
        config.audit.flush_timeout_ms = 0;
        assert!(config.validate().is_err());

        config.audit.flush_timeout_ms = MAX_AUDIT_FLUSH_TIMEOUT_MS;
        assert!(config.validate().is_ok());
        config.audit.flush_timeout_ms = MAX_AUDIT_FLUSH_TIMEOUT_MS + 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn no_log_mode_removes_every_external_sink_and_filter() {
        let config = LoggingConfig {
            mode: LoggingMode::NoLog,
            log_to_file: true,
            file_path: Some(PathBuf::from("runtime.log")),
            log_to_stdout: true,
            syslog_addr: Some("127.0.0.1:514".parse().unwrap()),
            ..Default::default()
        };
        let effective = config.effective();
        assert_eq!(effective.level, "off");
        assert!(!effective.log_to_file);
        assert!(effective.file_path.is_none());
        assert!(!effective.log_to_stdout);
        assert!(effective.syslog_addr.is_none());
    }

    #[test]
    fn test_crypto_force_aead_rejects_internal_width_backends() {
        for force in ["aegis-128x4", "aegis128x4", "aegis-128x8", "aegis128x8"] {
            let mut config = EngineConfig::default();
            config.crypto.force_aead = force.to_string();
            assert!(config.validate().is_err(), "{force} must stay internal-only");
        }
    }

    #[test]
    fn private_packet_policy_roundtrips_as_typed_config_and_validates() {
        let config = EngineConfig::from_toml(
            "[crypto]\npacket_protection_mode = \"advanced-required\"\naead_preference = \"aegis\"\n[stealth]\nmode = \"manual\"\n",
        )
        .expect("private packet policy parses");
        assert_eq!(config.crypto.packet_protection_mode, PacketProtectionMode::AdvancedRequired);
        assert_eq!(config.crypto.aead_preference, AeadPreference::Aegis128L);
        assert_eq!(
            config.crypto.aead_preference.private_family(),
            Some(PrivateAeadFamily::Aegis128L)
        );
        config.validate().expect("typed private policy is semantically valid");

        let encoded = toml::to_string(&config).expect("private packet policy serializes");
        let decoded = EngineConfig::from_toml(&encoded).expect("private packet policy roundtrips");
        assert_eq!(decoded.crypto.packet_protection_mode, PacketProtectionMode::AdvancedRequired);
        assert_eq!(decoded.crypto.aead_preference, AeadPreference::Aegis128L);
    }

    #[test]
    fn test_parse_minimal_toml() {
        let toml = r#"
            [engine]
            mode = "client"

            [connection]
            remote = "127.0.0.1:4433"
        "#;

        let config = EngineConfig::from_toml(toml).unwrap();
        assert_eq!(config.engine.mode, EngineMode::Client);
        assert_eq!(config.connection.remote, "127.0.0.1:4433");
    }

    #[test]
    fn circuit_allows_an_explicit_local_bind_but_rejects_legacy_peer_fields() {
        let hop = crate::HopConfig {
            label: "Entry".to_string(),
            endpoint: "relay.example.com:4433".to_string(),
            sni: "relay.example.com".to_string(),
            qkey_id: "000000000001".to_string(),
            qkey_token_ref: "env:QUICFUSCATE_HOP_1_QKEY".to_string(),
            ..crate::HopConfig::default()
        };
        let mut config = EngineConfig {
            circuit: Some(CircuitConfig { hops: vec![hop], ..CircuitConfig::default() }),
            ..EngineConfig::default()
        };
        config.connection.local = "[::]:0".to_string();
        config.validate().expect("the physical entry still needs an operator-selected local bind");

        config.connection.remote = "198.51.100.7:4433".to_string();
        let error =
            config.validate().expect_err("legacy peer fields make circuit ownership ambiguous");
        assert!(error.to_string().contains("legacy connection endpoint"));
    }

    #[test]
    fn alternate_circuit_requires_distinct_parallel_bounded_routes() {
        let make_hop = |endpoint: &str, qkey_id: &str| crate::HopConfig {
            label: endpoint.to_string(),
            endpoint: endpoint.to_string(),
            sni: "relay.example.com".to_string(),
            qkey_id: qkey_id.to_string(),
            qkey_token_ref: format!("env:QKEY_{qkey_id}"),
            ..crate::HopConfig::default()
        };
        let primary = CircuitConfig {
            hops: vec![make_hop("primary.example.com:4433", "000000000001")],
            ..CircuitConfig::default()
        };
        let alternate = CircuitConfig {
            hops: vec![make_hop("alternate.example.com:4433", "000000000002")],
            ..CircuitConfig::default()
        };
        let mut config = EngineConfig {
            circuit: Some(primary),
            alternate_circuit: Some(alternate),
            ..EngineConfig::default()
        };
        config.validate().expect("distinct alternate circuit");

        config.alternate_circuit.as_mut().unwrap().hops[0].endpoint =
            "PRIMARY.EXAMPLE.COM.:4433".to_string();
        assert!(config.validate().expect_err("endpoint reuse").to_string().contains("endpoint"));

        config.alternate_circuit.as_mut().unwrap().hops[0].endpoint =
            "alternate.example.com:4433".to_string();
        config.alternate_circuit.as_mut().unwrap().hops[0].qkey_token_ref =
            config.circuit.as_ref().unwrap().hops[0].qkey_token_ref.clone();
        assert!(config
            .validate()
            .expect_err("credential reference reuse")
            .to_string()
            .contains("token reference"));
    }

    #[test]
    fn server_mode_rejects_client_circuit_sections() {
        let hop = crate::HopConfig {
            label: "Exit".to_string(),
            endpoint: "exit.example.com:4433".to_string(),
            sni: "exit.example.com".to_string(),
            qkey_id: "000000000001".to_string(),
            qkey_token_ref: "env:QKEY_EXIT".to_string(),
            ..crate::HopConfig::default()
        };
        let mut config = EngineConfig {
            circuit: Some(CircuitConfig { hops: vec![hop], ..CircuitConfig::default() }),
            ..EngineConfig::default()
        };
        config.engine.mode = EngineMode::Server;
        assert!(config.validate().expect_err("server circuit").to_string().contains("client-only"));
    }

    #[test]
    fn zero_rtt_stays_off_by_default_and_server_requires_anti_replay() {
        let defaults = EngineConfig::default();
        assert!(!defaults.connection.enable_0rtt);
        assert!(!defaults.transport.enable_early_data);
        defaults.validate().expect("defaults validate");

        let mut client = EngineConfig::default();
        client.engine.mode = EngineMode::Client;
        client.connection.enable_0rtt = true;
        client.anti_replay.enabled = false;
        client.validate().expect("client early data does not host the replay register");

        let mut server = EngineConfig::default();
        server.engine.mode = EngineMode::Server;
        server.transport.enable_early_data = true;
        server.anti_replay.enabled = false;
        let message = match server.validate() {
            Err(ConfigError::Validation(message)) => message,
            other => panic!("server 0-RTT without replay protection must fail: {other:?}"),
        };
        assert!(message.contains("server 0-RTT requires anti_replay.enabled = true"));

        server.anti_replay = AntiReplaySection::default();
        server.validate().expect("server early data with anti-replay validates");
    }

    /// Changing only the mode of a shipped sample must give the full mode.
    #[test]
    fn shipped_samples_leave_every_preset_value_to_the_mode() {
        for sample in ["quicfuscate.toml", "server-linux.default.toml"] {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config").join(sample);
            let mut config = EngineConfig::from_file(path).expect("sample parses");
            for mode in MODES {
                config.stealth.mode = mode;
                let runtime = config.stealth.to_runtime_config(&config.fingerprint_rotation);
                assert_eq!(runtime.expect("projection"), preset_of(mode), "{sample}: {mode:?}");
            }
        }
    }

    #[test]
    fn canonical_engine_document_validates_and_roundtrips_all_sections() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/quicfuscate.toml");
        let config = EngineConfig::from_file(path).expect("canonical engine config parses");
        config.validate().expect("canonical engine config validates");
        assert_eq!(config.transport.traffic_analysis.chaff_size_bytes, 1280);
        assert_eq!(config.fec.stream_every, 5);
        assert_eq!(config.optimization.memory_pool_size, 67_108_864);
        assert!(config.telemetry.enabled);
        assert_eq!(config.audit.max_segments, 8);
        assert_eq!(config.security.memory_lock_failure_policy, MemoryLockFailurePolicy::BestEffort);

        let encoded = toml::to_string(&config).expect("canonical engine config serializes");
        let decoded = EngineConfig::from_toml(&encoded).expect("serialized engine config parses");
        decoded.validate().expect("serialized engine config validates");
        assert_eq!(decoded.transport.quic_versions, config.transport.quic_versions);
        assert_eq!(decoded.transport.cc_algorithm, config.transport.cc_algorithm);
        assert_eq!(decoded.transport.traffic_analysis, config.transport.traffic_analysis);
        assert_eq!(
            decoded.transport.qkey_traffic_analysis_ceiling,
            config.transport.qkey_traffic_analysis_ceiling
        );
        assert_eq!(
            decoded.transport.intelligent_traffic_analysis_ceiling,
            config.transport.intelligent_traffic_analysis_ceiling
        );
        assert_eq!(decoded.fec.stream_every, config.fec.stream_every);
        assert_eq!(decoded.security.kill_switch, config.security.kill_switch);
        assert_eq!(
            decoded.security.memory_lock_failure_policy,
            config.security.memory_lock_failure_policy
        );
        assert_eq!(decoded.security.firewall.backend, config.security.firewall.backend);
    }

    #[test]
    fn canonical_circuit_example_validates_as_the_shared_operator_schema() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../config/circuit-client.example.toml");
        let config = EngineConfig::from_file(path).expect("canonical circuit example parses");
        config.validate().expect("canonical circuit example validates");

        let circuit = config.circuit.as_ref().expect("canonical circuit section");
        assert_eq!(circuit.hops.len(), 3);
        assert_eq!(circuit.max_hops, 3);
        assert_eq!(circuit.max_parallel_circuits, 2);
        assert!(!circuit.allow_single_hop_fallback);
        assert_eq!(circuit.hops.last().map(|hop| hop.role), Some(crate::HopRole::Exit));
        assert!(config.alternate_circuit.is_none());
    }

    #[test]
    fn a_circuit_with_a_removed_hop_key_still_starts() {
        let hop = |name: &str| {
            format!(
                "[[circuit.hops]]\nlabel = \"{name}\"\n\n[circuit.hops.policy]\nenable_traffic_padding = false\nenable_cover_ping = true\n\n"
            )
        };
        let config = EngineConfig::from_toml(&(hop("entry") + &hop("exit"))).expect("old circuit");
        let hops = config.circuit.expect("circuit").hops;
        assert_eq!(
            hops.iter().map(|hop| hop.label.as_str()).collect::<Vec<_>>(),
            ["entry", "exit"]
        );
        assert!(hops.iter().all(|hop| hop.policy.enable_traffic_padding == Some(false)));
    }

    /// Keys without an effect must not keep a server from starting after an update.
    #[test]
    fn a_file_with_removed_keys_still_starts_and_keeps_its_other_values() {
        let source = "[connection]\nremote = \"127.0.0.1:4433\"\n\n[nat_traversal]\nenabled = true\nmode = \"roaming\"\nstun_servers = [\"203.0.113.1:3478\"]\n\n[stealth]\nmode = \"performance\"\nuse_tls_cover = true\nmax_padding_size = 0\n\n[fec]\nmode = \"off\"\ninitial_mode = \"auto\"\nwindow_excellent = 0\nwindow_good = 10\nwindow_fair = 30\nwindow_poor = 50\nenable_partial = true\nenable_pid = true\n\n[adaptive_fec]\ninitial_mode = \"off\"\nforce_on = false\n";
        let config = EngineConfig::from_toml(source).expect("removed keys are ignored");
        assert_eq!(config.connection.remote, "127.0.0.1:4433");
        assert_eq!(config.stealth.mode, StealthMode::Performance);
        assert_eq!(config.fec.mode, crate::FecMode::Off);

        let error = EngineConfig::from_toml(&format!("{source}[engine]\nunknown = true\n"))
            .expect_err("other unknown keys stay an error");
        assert!(error.to_string().contains("unknown"), "{error}");
    }

    #[test]
    fn strict_engine_schema_rejects_unknown_keys_in_every_section() {
        let sections = [
            "engine",
            "connection",
            "circuit",
            "circuit.diversity",
            "alternate_circuit",
            "alternate_circuit.diversity",
            "transport",
            "transport.traffic_analysis",
            "transport.qkey_traffic_analysis_ceiling",
            "transport.intelligent_traffic_analysis_ceiling",
            "crypto",
            "interface",
            "telemetry",
            "logging",
            "audit",
            "fec",
            "stealth",
            "fingerprint_rotation",
            "optimization",
            "anti_replay",
            "security",
            "security.firewall",
        ];
        for section in sections {
            let source = format!("[{section}]\nunknown_audit_fixture = true\n");
            let error = EngineConfig::from_toml(&source)
                .expect_err("unknown section keys must not be silently dropped");
            assert!(
                error.to_string().contains("unknown_audit_fixture"),
                "unknown key was not reported for [{section}]: {error}"
            );
        }

        let error = EngineConfig::from_toml("top_level_unknown_audit_fixture = true\n")
            .expect_err("unknown top-level keys must not be silently dropped");
        assert!(error.to_string().contains("top_level_unknown_audit_fixture"));
    }

    #[test]
    fn validation_rejects_invalid_typed_strings_ranges_and_compatibility_values() {
        for source in [
            "[engine]\nmode = \"invalid\"\n",
            "[transport]\ncc_algorithm = \"invalid\"\n",
            "[fingerprint_rotation]\nmode = \"invalid\"\n",
        ] {
            assert!(EngineConfig::from_toml(source).is_err(), "invalid enum accepted: {source}");
        }

        let mut config = EngineConfig::default();
        // `padding_strategy` is inert under `dynamic` (TODO-1059) - validate
        // the legacy spelling on an explicit stealth mode.
        config.stealth.mode = StealthMode::Stealth;
        config.stealth.padding_strategy = Some("invalid".to_string());
        assert!(config.validate().is_err());
        config.stealth.padding_strategy = Some("adaptive".to_string());
        config.stealth.initial_browser = Some("invalid".to_string());
        assert!(config.validate().is_err());
        config.stealth.initial_browser = Some("chrome".to_string());
        config.fingerprint_rotation.profile_slots = Some(vec!["chrome@invalid".to_string()]);
        assert!(config.validate().is_err());

        config.fingerprint_rotation.profile_slots = Some(vec!["chrome:windows".to_string()]);
        assert!(config.validate().is_err(), "the legacy ':' slot grammar must be rejected");

        config.fingerprint_rotation.profile_slots = Some(vec!["safari@windows".to_string()]);
        assert!(config.validate().is_err(), "unsupported browser/OS pairs must be rejected");

        config.fingerprint_rotation.profile_slots = None;
        config.stealth.initial_browser = Some("safari".to_string());
        config.stealth.initial_os = Some("windows".to_string());
        assert!(
            config.validate().is_err(),
            "unsupported initial browser/OS pairs must be rejected"
        );
        config.stealth.initial_browser = Some("chrome".to_string());

        config.transport.max_udp_payload = 1199;
        assert!(config.validate().is_err());
        config.transport.max_udp_payload = 1500;
        config.fec.stream_every = 0;
        assert!(config.validate().is_err());
        config.fec.stream_every = 5;
        config.optimization.memory_pool_alignment = 0;
        assert!(config.validate().is_err());
        config.optimization.memory_pool_alignment = 64;
        config.anti_replay.max_entries = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn fingerprint_rotation_projection_preserves_slots_and_mode_semantics() {
        let mut config = EngineConfig::default();
        config.fingerprint_rotation.enabled = Some(true);
        config.fingerprint_rotation.interval_secs = Some(17);
        config.fingerprint_rotation.mode = Some(RotationMode::Slots);
        config.fingerprint_rotation.profile_slots =
            Some(vec!["firefox@linux".to_string(), "safari@macos".to_string()]);
        config.validate().expect("slot rotation configuration validates");
        let runtime = config
            .stealth
            .to_runtime_config(&config.fingerprint_rotation)
            .expect("slot rotation projects into runtime");
        assert!(runtime.enable_fingerprint_rotation);
        assert_eq!(runtime.fingerprint_rotation_interval, 17);
        assert_eq!(runtime.fingerprint_rotation_mode, qf_stealth::RotationMode::Slots);
        assert_eq!(
            runtime.fingerprint_rotation_profiles,
            vec![
                (qf_stealth::BrowserProfile::Firefox, qf_stealth::OsProfile::Linux),
                (qf_stealth::BrowserProfile::Safari, qf_stealth::OsProfile::MacOS),
            ]
        );
        assert_eq!(runtime.rotation_profile_slots(), runtime.fingerprint_rotation_profiles);

        let mut fixed = config.fingerprint_rotation.clone();
        fixed.mode = Some(RotationMode::Fixed);
        let fixed_runtime = config
            .stealth
            .to_runtime_config(&fixed)
            .expect("fixed rotation configuration projects");
        assert!(fixed_runtime.rotation_profile_slots().is_empty());

        let mut all = config.fingerprint_rotation.clone();
        all.mode = Some(RotationMode::All);
        all.profile_slots = None;
        let all_runtime =
            config.stealth.to_runtime_config(&all).expect("all rotation configuration projects");
        assert!(!all_runtime.rotation_profile_slots().is_empty());

        config.stealth.initial_os = Some("macos".to_string());
        config.fingerprint_rotation.profile_slots = Some(vec!["safari".to_string()]);
        config.fingerprint_rotation.mode = Some(RotationMode::Slots);
        config.validate().expect("browser-only slots inherit the initial OS");
        let inherited_runtime = config
            .stealth
            .to_runtime_config(&config.fingerprint_rotation)
            .expect("browser-only slot projects with the initial OS");
        assert_eq!(
            inherited_runtime.rotation_profile_slots(),
            vec![(qf_stealth::BrowserProfile::Safari, qf_stealth::OsProfile::MacOS)]
        );

        let mut empty_slots = config.fingerprint_rotation.clone();
        empty_slots.profile_slots = Some(Vec::new());
        empty_slots.mode = Some(RotationMode::Slots);
        assert!(empty_slots.validate().is_err());
    }

    #[test]
    fn test_validation_fails_partial_tun_addressing() {
        let mut config = EngineConfig::default();
        config.interface.tun_ip = Some("10.8.0.1".parse().unwrap());
        config.interface.tun_netmask = None;
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_validation_fails_mixed_tun_address_family() {
        let mut config = EngineConfig::default();
        config.interface.tun_ip = Some("10.8.0.1".parse().unwrap());
        config.interface.tun_netmask = Some("ffff:ffff:ffff:ffff::".parse().unwrap());
        assert!(config.validate().is_err());
    }

    #[test]
    fn client_tunnel_addresses_project_ipv4_ipv6_and_roundtrip() {
        let mut config = EngineConfig::default();
        config.interface.tun_ip = Some("10.20.30.40".parse().expect("IPv4 address"));
        config.interface.tun_netmask = Some("255.255.255.0".parse().expect("IPv4 netmask"));
        config.interface.tun_ip6 = Some("fd00::42".parse().expect("IPv6 address"));
        config.interface.tun_prefix6 = Some(64);

        let addresses =
            config.interface.client_tunnel_addresses().expect("dual-stack address model");
        assert_eq!(
            addresses.ipv4,
            Some(ClientTunnelIpv4 {
                address: "10.20.30.40".parse().expect("IPv4 address"),
                prefix: 24,
            })
        );
        assert_eq!(
            addresses.ipv6,
            Some(ClientTunnelIpv6 {
                address: "fd00::42".parse().expect("IPv6 address"),
                prefix: 64,
            })
        );

        let encoded = toml::to_string(&config).expect("serialize dual-stack config");
        let decoded = EngineConfig::from_toml(&encoded).expect("parse dual-stack config");
        assert_eq!(decoded.interface.tun_ip6, config.interface.tun_ip6);
        assert_eq!(decoded.interface.tun_prefix6, config.interface.tun_prefix6);
        decoded.validate().expect("round-tripped dual-stack config validates");
    }

    #[test]
    fn client_tunnel_addresses_accept_legacy_ipv6_single_family() {
        let mut config = EngineConfig::default();
        config.interface.tun_ip = Some("2001:db8:42::2".parse().expect("IPv6 address"));
        config.interface.tun_netmask = Some("ffff:ffff:ffff:ffff::".parse().expect("IPv6 netmask"));

        let addresses =
            config.interface.client_tunnel_addresses().expect("legacy IPv6 address model");
        assert_eq!(addresses.ipv4, None);
        assert_eq!(
            addresses.ipv6,
            Some(ClientTunnelIpv6 {
                address: "2001:db8:42::2".parse().expect("IPv6 address"),
                prefix: 64,
            })
        );
    }

    #[test]
    fn client_tunnel_addresses_reject_non_contiguous_legacy_netmasks() {
        let mut config = EngineConfig::default();
        config.interface.tun_ip = Some("10.20.30.40".parse().expect("IPv4 address"));
        config.interface.tun_netmask = Some("255.0.255.0".parse().expect("IPv4 netmask"));
        assert!(config
            .interface
            .client_tunnel_addresses()
            .expect_err("non-contiguous IPv4 netmask must fail")
            .to_string()
            .contains("contiguous IPv4"));

        config.interface.tun_ip = Some("2001:db8:42::2".parse().expect("IPv6 address"));
        config.interface.tun_netmask = Some("ffff:ffff:ffff:fffd::".parse().expect("IPv6 netmask"));
        assert!(config
            .interface
            .client_tunnel_addresses()
            .expect_err("non-contiguous IPv6 netmask must fail")
            .to_string()
            .contains("contiguous IPv6"));
    }

    #[test]
    fn validation_rejects_partial_canonical_ipv6_addressing() {
        let mut config = EngineConfig::default();
        config.interface.tun_ip6 = Some("fd00::42".parse().expect("IPv6 address"));
        assert!(config.validate().is_err());

        config.interface.tun_ip6 = None;
        config.interface.tun_prefix6 = Some(64);
        assert!(config.validate().is_err());
    }

    #[test]
    fn validation_rejects_invalid_canonical_ipv6_prefix_and_mtu() {
        let mut config = EngineConfig::default();
        config.interface.tun_ip6 = Some("fd00::42".parse().expect("IPv6 address"));
        config.interface.tun_prefix6 = Some(129);
        assert!(config.validate().is_err());

        config.interface.tun_prefix6 = Some(64);
        config.interface.tun_mtu = 1279;
        assert!(config.validate().is_err());
    }

    #[test]
    fn validation_rejects_two_ipv6_address_sources() {
        let mut config = EngineConfig::default();
        config.interface.tun_ip = Some("2001:db8:42::2".parse().expect("legacy IPv6 address"));
        config.interface.tun_netmask =
            Some("ffff:ffff:ffff:ffff::".parse().expect("legacy IPv6 netmask"));
        config.interface.tun_ip6 = Some("fd00::42".parse().expect("canonical IPv6 address"));
        config.interface.tun_prefix6 = Some(64);

        let error = config.validate().expect_err("duplicate IPv6 source must fail closed");
        assert!(error.to_string().contains("cannot be combined"));
    }

    #[test]
    fn test_firewall_config_default_is_auto_detect() {
        let config = EngineConfig::default();
        assert!(config.security.firewall.backend.is_none());
    }

    #[test]
    fn test_firewall_config_explicit_nftables() {
        let toml = r#"
            [security.firewall]
            backend = "nftables"
        "#;
        let config = EngineConfig::from_toml(toml).unwrap();
        assert_eq!(config.security.firewall.backend, Some(qf_firewall::FirewallBackend::Nftables));
    }

    #[test]
    fn test_firewall_config_explicit_iptables() {
        let toml = r#"
            [security.firewall]
            backend = "iptables"
        "#;
        let config = EngineConfig::from_toml(toml).unwrap();
        assert_eq!(config.security.firewall.backend, Some(qf_firewall::FirewallBackend::Iptables));
    }
}
