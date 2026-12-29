//! Decides from the measured loss whether repairs are sent at all.

use crate::cadence::CLEAN_LOSS;
use crate::policy::FecRuntimePolicy;
use crate::FecMode;
use qf_common::time_source::now_instant;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Samples in the average that selects the mode.
const AVERAGE_SAMPLES: usize = 10;

pub(crate) struct ModeManager {
    mode: FecMode,
    /// The newest average window and the sample before it.
    history: VecDeque<f32>,
    threshold: f32,
    min_down: Duration,
    last_switch: Instant,
}

fn average(samples: impl ExactSizeIterator<Item = f32>) -> f32 {
    let count = samples.len().max(1) as f32;
    samples.sum::<f32>() / count
}

impl ModeManager {
    pub(crate) fn new(mode: FecMode, hysteresis: f32, policy: &FecRuntimePolicy) -> Self {
        Self {
            mode,
            history: VecDeque::with_capacity(AVERAGE_SAMPLES + 2),
            threshold: policy.switch_threshold_override.unwrap_or(hysteresis).clamp(0.0025, 1.0),
            min_down: Duration::from_millis(policy.switch_min_down_ms),
            last_switch: now_instant(),
        }
    }

    /// Feed one loss estimate and return the mode to use from now on.
    ///
    /// Protection starts on a clear rise or after 3 lossy samples. It ends after
    /// 4 clean samples, not before `min_down` has passed. `clean_proof` means that
    /// the transport saw a long run of packets without a loss. That is stronger
    /// than the average and ends protection without waiting for it.
    pub(crate) fn update(&mut self, loss: f32, clean_proof: bool) -> FecMode {
        let loss = if loss.is_finite() { loss.clamp(0.0, 1.0) } else { 0.0 };
        self.history.push_back(loss);
        if self.history.len() > AVERAGE_SAMPLES + 1 {
            self.history.pop_front();
        }
        let newest_first = self.history.iter().rev().copied();
        let now_average = if self.history.len() >= AVERAGE_SAMPLES {
            average(newest_first.clone().take(AVERAGE_SAMPLES))
        } else {
            loss
        };
        let lossy = !clean_proof && now_average >= CLEAN_LOSS;
        let target = if lossy { FecMode::Streaming } else { FecMode::Zero };
        if target == self.mode {
            return self.mode;
        }
        let stable = |samples: usize| {
            self.history.len() >= samples
                && newest_first.clone().take(samples).all(|loss| (loss >= CLEAN_LOSS) == lossy)
        };
        let switch = if lossy {
            let before = newest_first.clone().skip(1);
            let rise = if before.len() == 0 { 0.0 } else { now_average - average(before) };
            rise >= self.threshold || stable(3)
        } else {
            now_instant().saturating_duration_since(self.last_switch) >= self.min_down
                && (clean_proof || stable(4))
        };
        if switch {
            self.mode = target;
            self.last_switch = now_instant();
        }
        self.mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(mode: FecMode, min_down_ms: u64) -> ModeManager {
        let policy = FecRuntimePolicy {
            switch_threshold_override: None,
            switch_min_down_ms: min_down_ms,
            stream_every_override: None,
            kalman_q_override: None,
            kalman_r_override: None,
        };
        ModeManager::new(mode, 0.1, &policy)
    }

    #[test]
    fn a_clear_rise_starts_protection_at_once() {
        let mut manager = manager(FecMode::Zero, 0);
        assert_eq!(manager.update(0.0, false), FecMode::Zero);
        assert_eq!(manager.update(0.1, false), FecMode::Streaming);
    }

    #[test]
    fn small_loss_needs_three_samples() {
        let mut manager = manager(FecMode::Zero, 0);
        assert_eq!(manager.update(0.01, false), FecMode::Zero);
        assert_eq!(manager.update(0.01, false), FecMode::Zero);
        assert_eq!(manager.update(0.01, false), FecMode::Streaming);
    }

    #[test]
    fn protection_ends_only_when_the_average_and_four_samples_are_clean() {
        let mut manager = manager(FecMode::Streaming, 0);
        for _ in 0..AVERAGE_SAMPLES {
            assert_eq!(manager.update(0.05, false), FecMode::Streaming);
        }
        for _ in 1..AVERAGE_SAMPLES {
            assert_eq!(manager.update(0.0, false), FecMode::Streaming);
        }
        assert_eq!(manager.update(0.0, false), FecMode::Zero);
    }

    #[test]
    fn a_clean_run_ends_protection_but_never_before_the_minimum_time() {
        assert_eq!(manager(FecMode::Streaming, 0).update(0.05, true), FecMode::Zero);
        assert_eq!(manager(FecMode::Streaming, 60_000).update(0.0, true), FecMode::Streaming);
    }

    #[test]
    fn values_that_are_no_loss_rate_count_as_clean() {
        let mut manager = manager(FecMode::Zero, 0);
        for loss in [f32::NAN, f32::INFINITY, -1.0] {
            assert_eq!(manager.update(loss, false), FecMode::Zero);
        }
    }
}
