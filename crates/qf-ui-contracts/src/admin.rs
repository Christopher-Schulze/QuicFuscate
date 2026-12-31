//! Messages between the admin interface and the HTTP interface of the server, below `/api`.
use crate::log::LogLevel;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Header with the token that every changing request has to repeat.
pub const CSRF_TOKEN_HEADER: &str = "X-CSRF-Token";
/// Header with a value that is used only once.
pub const CSRF_NONCE_HEADER: &str = "X-CSRF-Nonce";

/// Frame around every answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Answer<Data> {
    pub success: bool,
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    pub data: Option<Data>,
}

/// `GET /api/admin/auth`, and what `POST /api/login` answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub user: String,
    /// The first password has to be replaced before anything else is possible.
    pub requires_password_change: bool,
}

/// Longest name of the administrator, in characters.
pub const MAX_USERNAME: usize = 64;
/// Limits of the password in bytes.
pub const MIN_PASSWORD: usize = 6;
pub const MAX_PASSWORD: usize = 256;

/// `POST /api/login`
#[derive(Clone, Serialize, Deserialize)]
pub struct Login {
    pub username: String,
    pub password: String,
}

/// `POST /api/admin/auth`
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AccountUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_username: Option<String>,
    pub current_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_password: Option<String>,
}

/// `GET /api/status`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub uptime_secs: u64,
    pub clients_active: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub listen: String,
}

/// `GET /api/metrics/json`. Values that are no whole number are left out.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    pub metrics: HashMap<String, serde_json::Value>,
}

impl Metrics {
    pub const REJECTED: &'static str = "quicfuscate_connections_rejected";
    pub const BYTES_IN: &'static str = "quicfuscate_bytes_in_total";
    pub const BYTES_OUT: &'static str = "quicfuscate_bytes_out_total";

    pub fn count(&self, name: &str) -> Option<u64> {
        self.metrics.get(name)?.as_u64()
    }
}

/// One entry of `GET /api/clients`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    /// Names the client in all other requests.
    pub id: String,
    pub ip: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// `GET /api/blocked`
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedAddresses {
    pub ips: Vec<String>,
}

/// `POST /api/block` and `POST /api/unblock`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    pub ip: String,
}

/// Effective per-session bandwidth, quota, and scheduling policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthPolicy {
    /// Sustained rate per direction in bytes per second. Zero disables rate limiting.
    pub rate_bytes_per_second: u64,
    /// Initial and maximum burst per direction in bytes. Zero disables rate limiting.
    pub burst_bytes: u64,
    /// Combined uplink plus downlink quota per UTC day. Zero means unlimited.
    pub daily_quota_bytes: u64,
    /// Combined uplink plus downlink quota per UTC calendar month. Zero means unlimited.
    pub monthly_quota_bytes: u64,
    /// Deficit-round-robin weight. Higher values receive proportionally more service.
    pub weight: u16,
}

impl BandwidthPolicy {
    pub const MAX_WEIGHT: u16 = 1_000;

    pub fn validate(&self) -> Result<(), String> {
        if (self.rate_bytes_per_second == 0) != (self.burst_bytes == 0) {
            return Err(
                "bandwidth rate_bytes_per_second and burst_bytes must both be zero or nonzero"
                    .to_string(),
            );
        }
        if self.weight == 0 || self.weight > Self::MAX_WEIGHT {
            return Err(format!("bandwidth weight must be between 1 and {}", Self::MAX_WEIGHT));
        }
        Ok(())
    }
}

impl Default for BandwidthPolicy {
    fn default() -> Self {
        Self {
            rate_bytes_per_second: 0,
            burst_bytes: 0,
            daily_quota_bytes: 0,
            monthly_quota_bytes: 0,
            weight: 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bandwidth {
    pub policy: BandwidthPolicy,
    pub uplink_available_bytes: u64,
    pub downlink_available_bytes: u64,
    pub daily_used_bytes: u64,
    pub daily_remaining_bytes: u64,
    pub monthly_used_bytes: u64,
    pub monthly_remaining_bytes: u64,
}

/// `GET /api/clients/ID/bandwidth`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientBandwidth {
    pub client_id: String,
    pub bandwidth: Bandwidth,
}

/// `GET /api/config` and `POST /api/config`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFile {
    /// The TOML text as it is on disk.
    pub config: String,
}

/// How much the server writes to its log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogMode {
    Verbose,
    #[default]
    Normal,
    Minimal,
    NoLog,
}

/// `GET /api/config/logging` and `POST /api/config/logging`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSettings {
    pub mode: LogMode,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    /// Unix time in milliseconds. Only meaningful when `timestamp_valid` is set.
    pub ts: u64,
    pub timestamp_valid: bool,
    pub level: LogLevel,
    pub msg: String,
}

/// `GET /api/logs?cursor=N`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logs {
    pub lines: Vec<LogLine>,
    /// Pass this to the next request to get only newer lines.
    pub cursor: u64,
}

/// What the server remembers about an issued QKey. The key itself is not part of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QKeyEntry {
    pub id: String,
    /// Unix time in seconds.
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub stealth: Option<String>,
    #[serde(default)]
    pub fec: Option<String>,
}

/// `GET /api/qkeys`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QKeyList {
    pub keys: Vec<QKeyEntry>,
}

/// How the name in the TLS handshake of a QKey is chosen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SniStrategy {
    #[default]
    AutoRotating,
    /// The name in `sni_domain`.
    Fixed,
    Off,
}

/// `POST /api/qkey`
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QKeyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default)]
    pub sni_strategy: SniStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec: Option<String>,
}

/// The only answer that contains a whole QKey.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedQKey {
    pub qkey: String,
    /// Unix time in seconds.
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// `POST /api/qkeys/revoke`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QKeyId {
    pub id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceState {
    Stopped,
    Running,
    /// Present clients may finish, new ones are refused.
    Draining,
}

/// `GET /api/drain/status`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainStatus {
    pub state: ServiceState,
    pub active_connections: u64,
    pub grace_period_ms: u64,
    pub drain_elapsed_ms: u64,
}
