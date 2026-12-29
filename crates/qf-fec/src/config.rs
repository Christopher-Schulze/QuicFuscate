use crate::codecs::{FecControlPolicy, FecMode};

/// Longest burst window of the loss estimator, in samples.
const MAX_BURST_WINDOW: usize = 2048;

/// Minimal engine-facing mode contract used by the FEC compatibility adapter.
pub trait EngineFecMode {
    /// Returns true when the engine requests adaptive FEC operation.
    fn adaptive_requested(self) -> bool;
}

/// Engine configuration projection required to build the runtime FEC policy.
pub trait EngineFecSection {
    /// Returns true when the engine mode is adaptive rather than disabled.
    fn mode_is_auto(&self) -> bool;
    /// Whether mode hysteresis is enabled.
    fn enable_hysteresis(&self) -> bool;
    /// Whether Kalman smoothing is enabled.
    fn enable_kalman(&self) -> bool;
    /// Streaming emission period.
    fn stream_every(&self) -> usize;
}

/// Configuration for adaptive FEC behavior and controller settings.
#[derive(Debug, Clone)]
pub struct FecConfig {
    /// Operator-owned control policy. This is never inferred from the active codec mode.
    pub control_policy: FecControlPolicy,
    /// EMA smoothing factor for loss estimation (0..1).
    pub lambda: f32,
    /// Sliding window capacity for burst-loss detection.
    pub burst_window: usize,
    /// Minimum loss delta required to trigger a mode switch.
    pub hysteresis: f32,
    /// FEC mode to use at startup before adaptation kicks in.
    pub initial_mode: FecMode,
    /// When true, FEC will never downshift to `Zero`.
    pub force_on: bool,
    /// Enable Kalman filter for loss rate smoothing.
    pub kalman_enabled: bool,
    /// Kalman process noise covariance.
    pub kalman_q: f32,
    /// Kalman measurement noise covariance.
    pub kalman_r: f32,
    /// Override for streaming repair emission interval (packets between repairs).
    pub configured_stream_every: Option<usize>,
}

impl FecConfig {
    /// Build FEC config from an engine-owned `[fec]` section.
    pub fn from_engine_section<S: EngineFecSection>(section: &S) -> Self {
        Self {
            control_policy: if section.mode_is_auto() {
                FecControlPolicy::Auto
            } else {
                FecControlPolicy::Off
            },
            hysteresis: if section.enable_hysteresis() { 0.1 } else { 0.0 },
            kalman_enabled: section.enable_kalman(),
            configured_stream_every: Some(section.stream_every().max(1)),
            ..Self::product_default()
        }
    }

    /// Return the production-default FEC configuration.
    pub fn product_default() -> Self {
        Self {
            control_policy: FecControlPolicy::Auto,
            lambda: 0.15,
            burst_window: 16,
            hysteresis: 0.1,
            initial_mode: FecMode::Zero,
            force_on: false,
            kalman_enabled: true,
            kalman_q: 0.001,
            kalman_r: 0.01,
            configured_stream_every: Some(5),
        }
    }

    /// Override operator policy and its compatible bootstrap mode.
    pub fn apply_engine_mode<M: EngineFecMode>(&mut self, mode: M) {
        if mode.adaptive_requested() {
            self.control_policy = FecControlPolicy::Auto;
            self.initial_mode = FecMode::Zero;
        } else {
            self.control_policy = FecControlPolicy::Off;
            self.initial_mode = FecMode::Zero;
        }
        self.force_on = false;
    }

    /// Parse FEC configuration from a TOML string containing `[adaptive_fec]`.
    pub fn from_toml(s: &str) -> Result<Self, Box<dyn std::error::Error>> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Root {
            adaptive_fec: Adaptive,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Adaptive {
            #[serde(alias = "policy")]
            control_policy: Option<String>,
            lambda: Option<f32>,
            burst_window: Option<usize>,
            hysteresis: Option<f32>,
            kalman_enabled: Option<bool>,
            kalman_q: Option<f32>,
            kalman_r: Option<f32>,
            stream_every: Option<usize>,
            initial_mode: Option<String>,
            force_on: Option<bool>,
            modes: Option<toml::Value>,
        }

        let raw: Root = toml::from_str(s)?;
        let af = raw.adaptive_fec;
        if af.modes.is_some() {
            log::warn!("adaptive_fec.modes no longer has an effect: FEC has one window size");
        }
        let initial_mode = initial_mode(af.initial_mode.as_deref().unwrap_or("auto"))?;
        let control_policy = match af.control_policy.as_deref().map(str::trim) {
            None | Some("") | Some("auto") => FecControlPolicy::Auto,
            Some("off") => FecControlPolicy::Off,
            Some(value) => {
                return Err(format!(
                    "adaptive_fec.control_policy must be 'off' or 'auto', got '{value}'"
                )
                .into());
            }
        };
        Ok(Self {
            control_policy,
            lambda: af.lambda.unwrap_or(0.1),
            burst_window: af.burst_window.unwrap_or(20),
            hysteresis: af.hysteresis.unwrap_or(0.02),
            initial_mode,
            force_on: af.force_on.unwrap_or(false),
            kalman_enabled: af.kalman_enabled.unwrap_or(false),
            kalman_q: af.kalman_q.unwrap_or(0.001),
            kalman_r: af.kalman_r.unwrap_or(0.01),
            configured_stream_every: af.stream_every,
        })
    }

    /// Load FEC configuration from a TOML file on disk.
    pub fn from_file(path: &std::path::Path) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = std::fs::read_to_string(path)?;
        Self::from_toml(&contents)
    }

    /// Validate all configuration parameters, returning an error message on invalid values.
    pub fn validate(&self) -> Result<(), String> {
        if self.control_policy == FecControlPolicy::Off && self.force_on {
            return Err("force_on cannot be enabled while FEC control policy is off".into());
        }
        if !(0.0..=1.0).contains(&self.lambda) {
            return Err("lambda must be between 0 and 1".into());
        }
        if self.burst_window == 0 || self.burst_window > MAX_BURST_WINDOW {
            return Err(format!("burst_window must be between 1 and {MAX_BURST_WINDOW}"));
        }
        if !self.hysteresis.is_finite() || self.hysteresis < 0.0 || self.hysteresis >= 1.0 {
            return Err("hysteresis must be between 0 (inclusive) and 1".into());
        }
        if !(1e-8f32..=1.0f32).contains(&self.kalman_q) {
            return Err("kalman_q must be between 1e-8 and 1.0".into());
        }
        if !(1e-8f32..=1.0f32).contains(&self.kalman_r) {
            return Err("kalman_r must be between 1e-8 and 1.0".into());
        }
        if matches!(self.configured_stream_every, Some(0)) {
            return Err("configured_stream_every must be > 0".into());
        }
        Ok(())
    }
}

impl Default for FecConfig {
    fn default() -> Self {
        Self {
            control_policy: FecControlPolicy::Auto,
            lambda: 0.1,
            burst_window: 20,
            hysteresis: 0.02,
            initial_mode: FecMode::Zero,
            force_on: false,
            kalman_enabled: false,
            kalman_q: 0.001,
            kalman_r: 0.01,
            configured_stream_every: None,
        }
    }
}

fn initial_mode(value: &str) -> Result<FecMode, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "auto" | "off" | "zero" => Ok(FecMode::Zero),
        "on" | "streaming" => Ok(FecMode::Streaming),
        "light" | "normal" | "medium" | "strong" | "extreme" | "ultra" | "fountain" => {
            log::warn!("adaptive_fec.initial_mode '{value}' no longer exists; using streaming");
            Ok(FecMode::Streaming)
        }
        _ => Err(format!(
            "adaptive_fec.initial_mode must be auto, off, on, zero or streaming, got '{value}'"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(keys: &str) -> Result<FecConfig, String> {
        let config = FecConfig::from_toml(&format!("[adaptive_fec]\n{keys}\n"))
            .map_err(|error| error.to_string())?;
        config.validate().map(|()| config)
    }

    #[test]
    fn a_standalone_file_sets_every_value() {
        let config = parse(
            "policy = \"auto\"\ninitial_mode = \"on\"\nforce_on = true\nlambda = 0.15\nburst_window = 16\nhysteresis = 0.1\nkalman_enabled = true\nkalman_q = 0.01\nkalman_r = 0.1\nstream_every = 7",
        )
        .expect("valid file");
        assert_eq!(config.control_policy, FecControlPolicy::Auto);
        assert_eq!(config.initial_mode, FecMode::Streaming);
        assert!(config.force_on && config.kalman_enabled);
        assert_eq!((config.lambda, config.burst_window, config.hysteresis), (0.15, 16, 0.1));
        assert_eq!((config.kalman_q, config.kalman_r), (0.01, 0.1));
        assert_eq!(config.configured_stream_every, Some(7));
    }

    #[test]
    fn files_that_name_a_removed_mode_still_load() {
        let config =
            parse("initial_mode = \"strong\"\n[[adaptive_fec.modes]]\nname = \"strong\"\nw0 = 512")
                .expect("old file");
        assert_eq!(config.initial_mode, FecMode::Streaming);
    }

    #[test]
    fn values_outside_their_range_are_rejected() {
        for keys in [
            "policy = \"always\"",
            "initial_mode = \"fast\"",
            "policy = \"off\"\nforce_on = true",
            "lambda = 1.5",
            "lambda = nan",
            "burst_window = 0",
            "burst_window = 2049",
            "hysteresis = 1.0",
            "kalman_q = 0.0",
            "kalman_r = 2.0",
            "stream_every = 0",
            "unknown = 1",
        ] {
            assert!(parse(keys).is_err(), "{keys}");
        }
    }
}
