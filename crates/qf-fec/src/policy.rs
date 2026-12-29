//! Tuning values that the environment can override.

use qf_common::env_utils::EnvSnapshot;

#[derive(Clone, Debug, PartialEq)]
#[doc(hidden)]
pub struct FecRuntimePolicy {
    pub switch_threshold_override: Option<f32>,
    pub switch_min_down_ms: u64,
    pub stream_every_override: Option<usize>,
    pub kalman_q_override: Option<f32>,
    pub kalman_r_override: Option<f32>,
}

impl FecRuntimePolicy {
    pub fn detect_with_snapshot(environment: &EnvSnapshot) -> Self {
        Self {
            switch_threshold_override: environment
                .parse_finite_f32("QUICFUSCATE_FEC_SWITCH_THRESH")
                .map(|value| {
                    let clamped = value.clamp(0.0, 1.0);
                    if clamped != value {
                        log::warn!(
                            "QUICFUSCATE_FEC_SWITCH_THRESH must be between 0.0 and 1.0; clamping override"
                        );
                    }
                    clamped
                }),
            switch_min_down_ms: environment
                .parse::<u64>("QUICFUSCATE_FEC_SWITCH_MIN_DOWN_MS")
                .unwrap_or(450)
                .min(3_600_000),
            stream_every_override: environment
                .parse::<usize>("QUICFUSCATE_FEC_STREAM_EVERY")
                .map(|value| value.clamp(1, 32)),
            kalman_q_override: environment.parse_positive_f32("QUICFUSCATE_KALMAN_Q"),
            kalman_r_override: environment.parse_positive_f32("QUICFUSCATE_KALMAN_R"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_environment_overrides_nothing() {
        let policy = FecRuntimePolicy::detect_with_snapshot(&EnvSnapshot::from_pairs([]));
        assert_eq!(policy.switch_min_down_ms, 450);
        assert_eq!(policy.switch_threshold_override, None);
        assert_eq!(policy.stream_every_override, None);
        assert_eq!(policy.kalman_q_override, None);
        assert_eq!(policy.kalman_r_override, None);
    }

    #[test]
    fn overrides_are_clamped_or_rejected_at_the_boundary() {
        let policy = FecRuntimePolicy::detect_with_snapshot(&EnvSnapshot::from_pairs([
            ("QUICFUSCATE_FEC_SWITCH_THRESH", "2.5"),
            ("QUICFUSCATE_FEC_SWITCH_MIN_DOWN_MS", "999999999"),
            ("QUICFUSCATE_FEC_STREAM_EVERY", "0"),
            ("QUICFUSCATE_KALMAN_Q", "-1"),
            ("QUICFUSCATE_KALMAN_R", "0.5"),
        ]));
        assert_eq!(policy.switch_threshold_override, Some(1.0));
        assert_eq!(policy.switch_min_down_ms, 3_600_000);
        assert_eq!(policy.stream_every_override, Some(1));
        assert_eq!(policy.kalman_q_override, None);
        assert_eq!(policy.kalman_r_override, Some(0.5));
    }
}
