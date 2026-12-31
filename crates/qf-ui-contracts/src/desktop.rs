//! Messages between the desktop interface and its Tauri host.
#[cfg(feature = "engine")]
mod engine;

use serde::{de::IgnoredAny, Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

/// JSON has no form for a number that could not be measured. It arrives as `null` and counts as zero.
fn null_as_zero<'de, D: Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
    Option::<f64>::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// State of the engine. `state` is its name, for example `Connected`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct EngineStatus {
    pub state: String,
    pub active_tunnel_id: Option<String>,
    pub last_error: Option<String>,
}

/// Counters of the running connection since it was opened. Bytes are those inside of the tunnel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ConnectionStats {
    #[serde(deserialize_with = "null_as_zero")]
    #[cfg_attr(feature = "specta", specta(type = f64))]
    pub latency_ms: f64,
    #[serde(deserialize_with = "null_as_zero")]
    #[cfg_attr(feature = "specta", specta(type = f64))]
    pub loss_percent: f64,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub bytes_in: u64,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub bytes_out: u64,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub packets_in: u64,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub packets_out: u64,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub uptime_secs: u64,
    pub fec_mode: String,
    pub stealth_mode: String,
    #[serde(deserialize_with = "null_as_zero")]
    #[cfg_attr(feature = "specta", specta(type = f64))]
    pub fec_activity_percent: f64,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub fec_recovered_packets: u64,
    pub current_sni: Option<String>,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub circuit_generation: u64,
    pub circuit_state: String,
    pub effective_tunnel_mtu: u16,
    pub hops: Vec<CircuitHopStats>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CircuitHopStats {
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub index: usize,
    pub role: String,
    pub established: bool,
    #[serde(deserialize_with = "null_as_zero")]
    #[cfg_attr(feature = "specta", specta(type = f64))]
    pub latency_ms: f64,
    pub datagram_budget: u16,
}

/// Content of a QKey that may be shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ParsedQKey {
    pub qkey_id: String,
    pub remote: String,
    pub sni: String,
    pub has_token: bool,
    pub stealth: Option<String>,
    pub fec: Option<String>,
    /// More settings as JSON text.
    pub extra: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct BufferedLogLine {
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub seq: u64,
    /// Unix time in milliseconds. Only meaningful when `timestamp_valid` is set.
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub ts_ms: u64,
    #[serde(default)]
    pub timestamp_valid: bool,
    /// Why the clock could not be read.
    #[serde(default)]
    pub timestamp_error: Option<String>,
    pub level: String,
    pub message: String,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct LogsResponse {
    /// Pass this to the next request to get only newer lines.
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub cursor: u64,
    pub lines: Vec<BufferedLogLine>,
}

/// A saved tunnel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PersistedTunnel {
    pub id: String,
    pub name: String,
    /// `host:port` or `[ipv6]:port`.
    pub remote: String,
    pub sni: String,
    pub qkey: String,
    /// Unix time in milliseconds. Zero comes from old files and is repaired by the host.
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub created_at: u64,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub has_token: bool,
    #[serde(default)]
    pub debug_sni_override: Option<String>,
    /// Without a circuit the tunnel has one hop, described by the fields above.
    #[serde(default)]
    pub circuit: Option<PersistedCircuit>,
    /// Stands by for a rotation.
    #[serde(default)]
    pub alternate_circuit: Option<PersistedCircuit>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PersistedCircuit {
    pub hops: Vec<PersistedCircuitHop>,
    #[serde(default = "default_max_hops")]
    pub max_hops: u8,
    #[serde(default = "default_parallel_circuits")]
    pub max_parallel_circuits: u8,
    #[serde(default)]
    pub allow_single_hop_fallback: bool,
    #[serde(default)]
    pub diversity: PersistedDiversityPolicy,
}

/// In which respects all hops have to differ.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedDiversityPolicy {
    pub provider: bool,
    pub region: bool,
    pub jurisdiction: bool,
    #[serde(alias = "failure_domain")]
    pub failure_domain: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PersistedCircuitHop {
    pub id: String,
    pub label: String,
    pub remote: String,
    pub sni: String,
    #[serde(default)]
    pub qkey_id: String,
    pub qkey: String,
    pub role: HopRole,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub jurisdiction: Option<String>,
    #[serde(default)]
    pub failure_domain: Option<String>,
    #[serde(default = "default_verify_peer")]
    pub verify_peer: bool,
    #[serde(default)]
    pub ca_file: String,
    #[serde(default = "default_connect_timeout_ms")]
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_idle_timeout_ms")]
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Number))]
    pub idle_timeout_ms: u64,
    #[serde(default)]
    pub policy: PersistedHopPolicy,
    #[serde(default)]
    pub has_token: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "kebab-case")]
pub enum HopRole {
    Relay,
    Exit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum FecMode {
    Off,
    Auto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum BrowserProfile {
    #[serde(alias = "Chrome")]
    Chrome,
    #[serde(alias = "Firefox")]
    Firefox,
    #[serde(alias = "Safari")]
    Safari,
    #[serde(alias = "Edge")]
    Edge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum OsProfile {
    #[serde(alias = "Windows")]
    Windows,
    #[serde(alias = "MacOS", alias = "mac", alias = "Mac")]
    MacOS,
    #[serde(alias = "Linux")]
    Linux,
    #[serde(alias = "IOS", alias = "iOS")]
    IOS,
    #[serde(alias = "Android")]
    Android,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(deny_unknown_fields)]
pub struct HopPersonaConfig {
    pub browser: BrowserProfile,
    pub os: OsProfile,
}

/// Deviations of one hop from the settings of the engine.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedHopPolicy {
    pub persona: Option<HopPersonaConfig>,
    pub fec_mode: Option<FecMode>,
    pub enable_traffic_padding: Option<bool>,
    pub enable_timing_obfuscation: Option<bool>,
    /// Written by releases up to 0.6.1. Old profiles must still load.
    #[serde(rename = "enableCoverPing", skip_serializing)]
    #[cfg_attr(feature = "specta", specta(skip))]
    pub removed_cover_ping: Option<IgnoredAny>,
}

const fn default_max_hops() -> u8 {
    3
}

const fn default_parallel_circuits() -> u8 {
    2
}

const fn default_verify_peer() -> bool {
    true
}

const fn default_connect_timeout_ms() -> u64 {
    10_000
}

const fn default_idle_timeout_ms() -> u64 {
    30_000
}

/// Everything the desktop application remembers. Older settings files stay readable as `settings` has no fixed form.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    pub schema_version: u32,
    pub tunnels: Vec<PersistedTunnel>,
    pub selected_tunnel_id: Option<String>,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Unknown))]
    pub settings: Value,
}

/// Arguments of `engine_connect`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct EngineConnectRequest {
    pub tunnel_id: String,
    pub qkey_data: String,
    pub sni_override: Option<String>,
    pub circuit: Option<PersistedCircuit>,
    pub alternate_circuit: Option<PersistedCircuit>,
    #[cfg_attr(feature = "specta", specta(type = specta_typescript::Unknown))]
    pub settings: Option<Value>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub const ALL: [Self; 5] = [Self::Error, Self::Warn, Self::Info, Self::Debug, Self::Trace];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|level| level.name() == name)
    }
}

/// Settings of the application. Fields this version does not know are kept when it saves.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub general: GeneralSettings,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GeneralSettings {
    pub log_level: LogLevel,
    pub auto_connect_on_launch: bool,
    pub start_at_login: bool,
    pub updater_enabled: bool,
    pub updater_channel: String,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            log_level: LogLevel::default(),
            auto_connect_on_launch: false,
            start_at_login: false,
            updater_enabled: false,
            updater_channel: "stable".to_owned(),
            other: Map::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_value_that_could_not_be_measured_counts_as_zero_and_garbage_is_refused() {
        let mut stats = json!({
            "latencyMs": null, "lossPercent": null, "bytesIn": 1, "bytesOut": 2, "packetsIn": 3, "packetsOut": 4,
            "uptimeSecs": 5, "fecMode": "auto", "stealthMode": "dynamic", "fecActivityPercent": null,
            "fecRecoveredPackets": 6, "currentSni": null, "circuitGeneration": 7, "circuitState": "direct",
            "effectiveTunnelMtu": 1392, "hops": []
        });
        let parsed: ConnectionStats = serde_json::from_value(stats.clone()).unwrap();
        assert_eq!((parsed.latency_ms, parsed.loss_percent, parsed.bytes_in), (0.0, 0.0, 1));
        for (field, bad) in [
            ("bytesIn", json!(-1)),
            ("latencyMs", json!("fast")),
            ("effectiveTunnelMtu", json!(65_536)),
        ] {
            let good = stats[field].take();
            stats[field] = bad;
            assert!(serde_json::from_value::<ConnectionStats>(stats.clone()).is_err(), "{field}");
            stats[field] = good;
        }
    }

    #[test]
    fn settings_of_other_versions_survive_a_round_trip() {
        let stored = json!({ "general": { "logLevel": "debug", "future": 1 }, "hardware": { "detectedFeatures": ["NEON"] } });
        let settings: AppSettings = serde_json::from_value(stored).unwrap();
        assert_eq!(
            (settings.general.log_level, settings.general.auto_connect_on_launch),
            (LogLevel::Debug, false)
        );
        let saved = serde_json::to_value(settings).unwrap();
        assert_eq!(saved["general"]["future"], 1);
        assert_eq!(saved["hardware"]["detectedFeatures"][0], "NEON");
        assert_eq!(saved["general"]["updaterChannel"], "stable");
    }

    #[test]
    fn a_circuit_from_an_old_file_gets_the_defaults() {
        let circuit: PersistedCircuit = serde_json::from_value(json!({
            "hops": [{ "id": "a", "label": "A", "remote": "h:1", "sni": "h", "qkey": "", "role": "exit", "policy": { "enableCoverPing": true, "persona": { "browser": "Chrome", "os": "mac" } } }],
            "diversity": { "failure_domain": true }
        }))
        .unwrap();
        assert_eq!(
            (circuit.max_hops, circuit.max_parallel_circuits, circuit.diversity.failure_domain),
            (3, 2, true)
        );
        let hop = &circuit.hops[0];
        assert_eq!(
            (hop.verify_peer, hop.connect_timeout_ms, hop.role),
            (true, 10_000, HopRole::Exit)
        );
        assert_eq!(
            hop.policy.persona,
            Some(HopPersonaConfig { browser: BrowserProfile::Chrome, os: OsProfile::MacOS })
        );
        assert!(!serde_json::to_string(&circuit).unwrap().contains("enableCoverPing"));
    }
}
