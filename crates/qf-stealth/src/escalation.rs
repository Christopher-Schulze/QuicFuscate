//! Probe-count-driven stealth escalation state.

use qf_common::env_utils::EnvSnapshot;
use qf_transport_types::IntelligentLevelHints;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

const PROBE_WINDOW_L1_MS: u64 = 60_000;
const PROBE_WINDOW_L2_MS: u64 = 120_000;
const MAX_PROBE_TIMESTAMP_BUCKETS: usize = 120_001;

#[derive(Clone, Copy)]
struct ProbeTimestampBucket {
    timestamp: u64,
    count: u32,
}

struct ProbeHistory {
    buckets: VecDeque<ProbeTimestampBucket>,
    /// Buckets at the front that have already left the 60-second window. The next look at the window starts behind
    /// them, so a flood of probes costs the same per probe however long it lasts.
    outside_l1: usize,
    count_60s: u32,
    count_120s: u32,
}

impl ProbeHistory {
    fn new() -> Self {
        Self { buckets: VecDeque::with_capacity(32), outside_l1: 0, count_60s: 0, count_120s: 0 }
    }

    fn record(&mut self, now: u64) {
        self.prune(now);

        if let Some(bucket) = self.buckets.back_mut() {
            if bucket.timestamp == now {
                bucket.count = bucket.count.saturating_add(1);
                self.count_60s = self.count_60s.saturating_add(1);
                self.count_120s = self.count_120s.saturating_add(1);
                return;
            }
        }

        if self.buckets.len() >= MAX_PROBE_TIMESTAMP_BUCKETS {
            self.remove_oldest();
        }

        self.buckets.push_back(ProbeTimestampBucket { timestamp: now, count: 1 });
        self.count_60s = self.count_60s.saturating_add(1);
        self.count_120s = self.count_120s.saturating_add(1);
    }

    fn prune(&mut self, now: u64) {
        let cutoff_120s = now.saturating_sub(PROBE_WINDOW_L2_MS);
        while let Some(&bucket) = self.buckets.front() {
            if bucket.timestamp < cutoff_120s {
                self.remove_oldest();
            } else {
                break;
            }
        }

        let cutoff_60s = now.saturating_sub(PROBE_WINDOW_L1_MS);
        while let Some(bucket) = self.buckets.get(self.outside_l1) {
            if bucket.timestamp >= cutoff_60s {
                break;
            }
            self.count_60s = self.count_60s.saturating_sub(bucket.count);
            self.outside_l1 += 1;
        }
    }

    fn remove_oldest(&mut self) {
        if let Some(bucket) = self.buckets.pop_front() {
            self.count_120s = self.count_120s.saturating_sub(bucket.count);
            if self.outside_l1 > 0 {
                self.outside_l1 -= 1;
            } else {
                self.count_60s = self.count_60s.saturating_sub(bucket.count);
            }
        }
    }

    #[cfg(any(test, feature = "rust-tests"))]
    fn clear(&mut self) {
        self.buckets.clear();
        self.outside_l1 = 0;
        self.count_60s = 0;
        self.count_120s = 0;
    }
}

/// Probe-count-based escalation state machine for Intelligent stealth mode.
///
/// Tracks probe detection timestamps in a sliding window and escalates/de-escalates
/// the stealth level based on configurable thresholds:
/// - Level 0 -> 1: requires >= `threshold_l1` probes within 60 seconds.
/// - Level 1 -> 2: requires >= `threshold_l2` probes within 120 seconds.
/// - De-escalation: after `quiet_period_secs` with zero probe detections.
///
/// This complements the controller's pressure-based hysteresis by providing
/// probe-count-driven escalation that matches the TODO-416 acceptance criteria.
pub struct EscalationState {
    /// Current escalation level (0=performance, 1=stealth, 2=Stealth MAX).
    current_level: AtomicU8,
    /// Bounded millisecond buckets for the independent 60/120-second windows.
    probe_timestamps: Mutex<ProbeHistory>,
    /// Time of the last probe detection (epoch millis, 0 = none).
    last_probe_detection_time: AtomicU64,
    /// Time of the last level change (epoch millis, 0 = none).
    last_level_change_time: AtomicU64,
    /// Connection-local level state shared with the controller.
    level_hints: Arc<IntelligentLevelHints>,
    /// Threshold for L0->L1 escalation (default: 3 probes in 60s).
    threshold_l1: u32,
    /// Threshold for L1->L2 escalation (default: 8 probes in 120s).
    threshold_l2: u32,
    /// Quiet period before de-escalation (default: 300 seconds).
    quiet_period_secs: u64,
}

impl EscalationState {
    #[doc(hidden)]
    pub fn new(level_hints: Arc<IntelligentLevelHints>, environment: &EnvSnapshot) -> Self {
        let threshold_l1 = environment
            .parse::<u32>("QUICFUSCATE_STEALTH_ESCALATION_PROBE_THRESHOLD_L1")
            .unwrap_or(3)
            .max(1);
        let threshold_l2 = environment
            .parse::<u32>("QUICFUSCATE_STEALTH_ESCALATION_PROBE_THRESHOLD_L2")
            .unwrap_or(8)
            .max(threshold_l1);
        Self {
            current_level: AtomicU8::new(0),
            probe_timestamps: Mutex::new(ProbeHistory::new()),
            last_probe_detection_time: AtomicU64::new(0),
            last_level_change_time: AtomicU64::new(0),
            level_hints,
            threshold_l1,
            threshold_l2,
            quiet_period_secs: environment
                .parse::<u64>("QUICFUSCATE_STEALTH_DEESCALATION_QUIET_PERIOD_SEC")
                .unwrap_or(300),
        }
    }

    #[inline]
    fn now_millis() -> u64 {
        qf_common::time_source::now_system()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Current escalation level.
    pub fn current_level(&self) -> u8 {
        self.current_level.load(Ordering::Relaxed)
    }

    /// Record a probe detection and check if escalation thresholds are met.
    /// Returns the new level if escalation occurred, None if no change.
    pub fn record_probe(&self) -> Option<u8> {
        let now = Self::now_millis();
        self.last_probe_detection_time.store(now, Ordering::Relaxed);

        let mut history = self.probe_timestamps.lock().unwrap_or_else(|p| p.into_inner());
        history.record(now);

        let count_120s = history.count_120s;
        let count_60s = history.count_60s;

        let current = self.current_level.load(Ordering::Relaxed);
        let new_level = match current {
            0 if count_60s >= self.threshold_l1 => 1u8,
            1 if count_120s >= self.threshold_l2 => 2u8,
            _ => return None,
        };

        if new_level > current {
            self.current_level.store(new_level, Ordering::Relaxed);
            self.last_level_change_time.store(now, Ordering::Relaxed);
            self.level_hints.set_probe_level(new_level);
            return Some(new_level);
        }
        None
    }

    /// Check if the quiet period has elapsed and de-escalate if so.
    /// Returns the new level if de-escalation occurred, None if no change.
    pub fn check_de_escalation(&self) -> Option<u8> {
        let current = self.current_level.load(Ordering::Relaxed);
        if current == 0 {
            return None;
        }

        let last_probe = self.last_probe_detection_time.load(Ordering::Relaxed);
        if last_probe == 0 {
            return None;
        }

        let last_level_change = self.last_level_change_time.load(Ordering::Relaxed);
        let quiet_reference = last_probe.max(last_level_change);
        let now = Self::now_millis();
        let quiet_ms = self.quiet_period_secs.saturating_mul(1000);
        if now.saturating_sub(quiet_reference) < quiet_ms {
            return None;
        }

        // Quiet period elapsed - de-escalate by one level.
        let new_level = current - 1;
        self.current_level.store(new_level, Ordering::Relaxed);
        // Keep the actual probe timestamp intact. The next check should measure
        // quiet time from the last real probe, not from the previous level drop.
        self.last_level_change_time.store(now, Ordering::Relaxed);
        self.level_hints.set_probe_level(new_level);
        Some(new_level)
    }

    /// Reset to level 0 and clear probe history (test-only).
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn reset(&self) {
        self.current_level.store(0, Ordering::Relaxed);
        self.last_probe_detection_time.store(0, Ordering::Relaxed);
        self.last_level_change_time.store(0, Ordering::Relaxed);
        self.level_hints.set_probe_level(0);
        let mut history = self.probe_timestamps.lock().unwrap_or_else(|p| p.into_inner());
        history.clear();
    }

    /// Number of probes in the 60-second window (test-only).
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn probe_count_60s(&self) -> u32 {
        let now = Self::now_millis();
        let mut history = self.probe_timestamps.lock().unwrap_or_else(|p| p.into_inner());
        history.prune(now);
        history.count_60s
    }
}

#[cfg(test)]
mod escalation_history_tests {
    use super::{
        ProbeHistory, MAX_PROBE_TIMESTAMP_BUCKETS, PROBE_WINDOW_L1_MS, PROBE_WINDOW_L2_MS,
    };

    #[test]
    fn same_millisecond_probes_share_one_bucket_and_preserve_count() {
        let mut history = ProbeHistory::new();

        for _ in 0..1024 {
            history.record(10_000);
        }

        assert_eq!(history.buckets.len(), 1);
        assert_eq!(history.buckets.front().expect("probe bucket").count, 1024);
        assert_eq!(history.count_60s, 1024);
        assert_eq!(history.count_120s, 1024);
    }

    #[test]
    fn timestamp_bucket_storage_has_a_fixed_hard_bound() {
        let mut history = ProbeHistory::new();

        for timestamp in 0..(MAX_PROBE_TIMESTAMP_BUCKETS as u64 + 256) {
            history.record(timestamp);
            assert!(history.buckets.len() <= MAX_PROBE_TIMESTAMP_BUCKETS);
        }

        assert_eq!(history.buckets.len(), MAX_PROBE_TIMESTAMP_BUCKETS);
    }

    #[test]
    fn counts_match_a_full_recount_for_every_probe_of_a_long_irregular_flood() {
        let mut history = ProbeHistory::new();
        let mut probes: Vec<u64> = Vec::new();
        let mut now = 1_000_000_u64;
        let mut random = 0x9E37_79B9_7F4A_7C15_u64;
        for step in 0..6_000 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            // Bursts within one millisecond, normal gaps, and pauses that empty one window or both.
            now += match random % 100 {
                0..=59 => 0,
                60..=97 => random % 90,
                98 => random % PROBE_WINDOW_L1_MS,
                _ if step % 7 == 0 => PROBE_WINDOW_L2_MS + random % 5_000,
                _ => 1,
            };
            history.record(now);
            probes.push(now);
            probes.retain(|probe| *probe >= now - PROBE_WINDOW_L2_MS);
            let recent = probes.iter().filter(|probe| **probe >= now - PROBE_WINDOW_L1_MS).count();
            assert_eq!(history.count_60s as usize, recent, "60 s window at step {step}");
            assert_eq!(history.count_120s as usize, probes.len(), "120 s window at step {step}");
            assert_eq!(
                history
                    .buckets
                    .iter()
                    .take(history.outside_l1)
                    .filter(|bucket| bucket.timestamp >= now - PROBE_WINDOW_L1_MS)
                    .count(),
                0
            );
        }
    }

    #[test]
    fn l1_and_l2_counts_expire_at_their_independent_boundaries() {
        let mut history = ProbeHistory::new();
        let now = 200_000;

        history.record(now - 60_001);
        history.record(now - 59_999);
        history.record(now);

        assert_eq!(history.count_60s, 2);
        assert_eq!(history.count_120s, 3);
    }
}
