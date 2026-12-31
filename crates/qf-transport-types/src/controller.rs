//! Root-independent configuration contract for the adaptive stealth controller.

use qf_common::env_utils::EnvSnapshot;

/// Name of a controller variable and its spelling of releases up to 0.6.1. The current one wins.
macro_rules! names {
    ($name:literal) => {
        [concat!("QUICFUSCATE_CONTROLLER_", $name), concat!("QUICFUSCATE_BRAIN_", $name)]
    };
}

/// Configuration for the sensor-fusion stealth controller that drives adaptive transport tuning.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct AdaptiveControllerConfig {
    /// Minimum ACK-eliciting threshold the controller may choose.
    pub ack_min: u64,
    /// Maximum ACK-eliciting threshold the controller may choose.
    pub ack_max: u64,
    /// Upper bound for jitter hints in microseconds (transport decides actual delay).
    pub jitter_max_us: u32,
    /// Number of bins for the packet-size histogram.
    pub size_bins: usize,
    /// Number of bins for the inter-arrival-time histogram.
    pub iat_bins: usize,
    /// Minimum milliseconds between successive policy actuator changes.
    pub policy_cooldown_ms: u64,
    /// Exponential decay factor applied to histograms each policy tick (0.8 - 1.0).
    pub hist_decay: f32,
}

impl Default for AdaptiveControllerConfig {
    fn default() -> Self {
        Self {
            ack_min: 1,
            ack_max: 12,
            jitter_max_us: 5000,
            size_bins: 16,
            iat_bins: 16,
            policy_cooldown_ms: 300,
            hist_decay: 0.98,
        }
    }
}

impl AdaptiveControllerConfig {
    /// Constructs a config from one captured environment snapshot, falling back to defaults on
    /// invalid cross-field values.
    #[doc(hidden)]
    pub fn from_env_with_snapshot(environment: &EnvSnapshot) -> Self {
        match Self::try_from_env_with_snapshot(environment) {
            Ok(config) => config,
            Err(error) => {
                log::warn!(
                    "Invalid AdaptiveController environment configuration: {error}; using defaults"
                );
                Self::default()
            }
        }
    }

    /// Constructs and validates a config from one captured environment snapshot.
    #[doc(hidden)]
    pub fn try_from_env_with_snapshot(environment: &EnvSnapshot) -> Result<Self, String> {
        let mut config = Self::default();
        if let Some(value) = environment.parse_first(names!("ACK_MAX")) {
            config.ack_max = value;
        }
        if let Some(value) = environment.parse_first(names!("JITTER_MAX_US")) {
            config.jitter_max_us = value;
        }
        if let Some(value) = environment.parse_first::<usize, 2>(names!("SIZE_BINS")) {
            config.size_bins = value.clamp(8, 64);
        }
        if let Some(value) = environment.parse_first::<usize, 2>(names!("IAT_BINS")) {
            config.iat_bins = value.clamp(8, 64);
        }
        if let Some(value) = environment.parse_first(names!("POLICY_COOLDOWN_MS")) {
            config.policy_cooldown_ms = value;
        }
        if let Some(value) = environment.parse_finite_f32_first(names!("HIST_DECAY")) {
            let clamped = value.clamp(0.80, 0.999);
            if clamped != value {
                log::warn!(
                    "QUICFUSCATE_CONTROLLER_HIST_DECAY must be between 0.80 and 0.999; clamping override"
                );
            }
            config.hist_decay = clamped;
        }
        config.validate()?;
        Ok(config)
    }

    /// Validates constraints that span multiple controller configuration fields.
    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), String> {
        if self.ack_min == 0 {
            return Err("ack_min must be greater than zero".to_string());
        }
        if self.ack_min > self.ack_max {
            return Err(format!(
                "ack_min ({}) must not exceed ack_max ({})",
                self.ack_min, self.ack_max
            ));
        }
        if self.ack_max > i64::MAX as u64 {
            return Err("ack_max exceeds the supported signed threshold range".to_string());
        }
        if !(1..=64).contains(&self.size_bins) || !(1..=64).contains(&self.iat_bins) {
            return Err("histogram bin counts must be between 1 and 64".to_string());
        }
        if !self.hist_decay.is_finite() || !(0.80..=0.999).contains(&self.hist_decay) {
            return Err("hist_decay must be finite and between 0.80 and 0.999".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::AdaptiveControllerConfig;
    use qf_common::env_utils::EnvSnapshot;

    #[test]
    fn defaults_are_valid_and_keep_controller_bounds() {
        let config = AdaptiveControllerConfig::default();
        assert!(config.validate().is_ok());
        assert_eq!(config.ack_min, 1);
        assert_eq!(config.ack_max, 12);
        assert_eq!(config.size_bins, 16);
    }

    #[test]
    fn validation_rejects_interdependent_ranges() {
        let invalid_ack = AdaptiveControllerConfig { ack_min: 4, ack_max: 2, ..Default::default() };
        assert!(invalid_ack.validate().is_err());

        let zero_ack = AdaptiveControllerConfig { ack_min: 0, ..Default::default() };
        assert!(zero_ack.validate().is_err());
    }

    #[test]
    fn former_names_still_work_and_the_current_name_wins() {
        let former = EnvSnapshot::from_pairs([
            ("QUICFUSCATE_BRAIN_ACK_MAX", "5"),
            ("QUICFUSCATE_BRAIN_HIST_DECAY", "0.9"),
        ]);
        let config = AdaptiveControllerConfig::from_env_with_snapshot(&former);
        assert_eq!((config.ack_max, config.hist_decay), (5, 0.9));

        let both = EnvSnapshot::from_pairs([
            ("QUICFUSCATE_BRAIN_ACK_MAX", "5"),
            ("QUICFUSCATE_CONTROLLER_ACK_MAX", "7"),
        ]);
        assert_eq!(AdaptiveControllerConfig::from_env_with_snapshot(&both).ack_max, 7);
    }

    #[test]
    fn environment_overrides_are_bounded_and_invalid_values_keep_defaults() {
        let environment = EnvSnapshot::from_pairs([
            ("QUICFUSCATE_BRAIN_ACK_MAX", "not-a-number"),
            ("QUICFUSCATE_BRAIN_SIZE_BINS", "1024"),
            ("QUICFUSCATE_BRAIN_HIST_DECAY", "NaN"),
        ]);
        let config = AdaptiveControllerConfig::from_env_with_snapshot(&environment);
        assert_eq!(config.ack_max, AdaptiveControllerConfig::default().ack_max);
        assert_eq!(config.size_bins, 64);
        assert_eq!(config.hist_decay, AdaptiveControllerConfig::default().hist_decay);
    }
}
