use super::*;
use crossbeam_utils::CachePadded;
use std::collections::VecDeque;

#[derive(Clone, Default, Debug)]
pub(super) struct Hist {
    pub(super) bins: VecDeque<u64>,
    pub(super) total: u64,
}

pub(super) fn new_atomic_bins(len: usize) -> Box<[CachePadded<AtomicU64>]> {
    (0..len.max(1)).map(|_| CachePadded::new(AtomicU64::new(0))).collect()
}

impl Hist {
    pub(super) fn new(n: usize) -> Self {
        let len = n.max(1);
        let mut bins: VecDeque<u64> = VecDeque::with_capacity(len);
        bins.resize(len, 0);
        Self { bins, total: 0 }
    }

    #[cfg(test)]
    pub(super) fn add(&mut self, idx: usize) {
        let i = idx.min(self.bins.len() - 1);
        self.bins[i] = self.bins[i].saturating_add(1);
        self.total = self.total.saturating_add(1);
    }
}

#[derive(Default)]
pub(super) struct PendingAckSamples {
    pub(super) sum_us: u128,
    pub(super) count: u64,
}

#[inline]
pub(super) fn decay_histogram_and_divergence(hist: &mut Hist, target: &[f64], decay: f64) -> f64 {
    let bins = hist.bins.make_contiguous();
    histogram::decay_histogram(bins, decay);
    hist.total = bins.iter().copied().sum();
    histogram::jensen_shannon_divergence(bins, hist.total, target)
}

/// Round trips far outside the usual range of their path. An outlier fades within seconds, so
/// one bad moment never keeps the controller busy.
#[derive(Debug, Default)]
pub(super) struct RttSpikes {
    last: Option<RttObservation>,
    weight: f64,
}

impl RttSpikes {
    const HALF_LIFE_SECS: f64 = 5.0;
    /// Least distance to the average. Below it the timer of either host is the usual cause.
    const MIN_EXCESS: Duration = Duration::from_millis(12);

    /// Take the state of the path once per policy step. Returns whether a new sample is an outlier.
    pub(super) fn observe(&mut self, rtt: Option<RttObservation>, elapsed: Duration) -> bool {
        self.weight *= 0.5f64.powf(elapsed.as_secs_f64() / Self::HALF_LIFE_SECS);
        let previous = std::mem::replace(&mut self.last, rtt);
        let (Some(rtt), Some(previous)) = (rtt, previous) else { return false };
        let limit = previous.smoothed + (previous.variance * 4).max(Self::MIN_EXCESS);
        let spike = rtt != previous && rtt.latest > limit;
        if spike {
            self.weight = (self.weight + 1.0).min(8.0);
        }
        spike
    }

    /// Recent outliers, zero once they have faded.
    pub(super) fn weight(&self) -> f64 {
        if self.weight < 0.5 {
            0.0
        } else {
            self.weight
        }
    }
}

#[derive(Debug)]
pub(super) struct AdaptiveControllerState {
    pub(super) ack_delay_ewma_us: f64,
    pub(super) rtt_spikes: RttSpikes,
    pub(super) ack_delay_sample_count: u64,
    pub(super) ect0: u64,
    pub(super) ect1: u64,
    pub(super) ce: u64,
    pub(super) size: Hist,
    pub(super) iat: Hist,
    pub(super) last_policy_change: Instant,
    pub(super) last_masque_hint: bool,
    pub(super) last_masque_hint_change: Instant,
    pub(super) prev_ect0: u64,
    pub(super) prev_ect1: u64,
    pub(super) prev_ce: u64,
    pub(super) ce_short_ewma: f64,
    pub(super) ce_long_ewma: f64,
    pub(super) ack_delay_long_ewma_us: f64,
    pub(super) max_pn_seen: u64,
    pub(super) reorder_count: u64,
    pub(super) pkt_count: u64,
    pub(super) reorder_recent_count: f64,
    pub(super) reorder_recent_packets: f64,
    pub(super) reorder_window_updated_at: Instant,
    pub(super) last_intelligent_level: u8,
    pub(super) last_intelligent_level_change: Instant,
    pub(super) size_profile_target: Vec<f64>,
    pub(super) iat_profile_target: Vec<f64>,
}

/// Actuator decisions produced by the consolidated mutation write-lock phase.
///
/// TODO-1060: the only writable actuators are the Reality/MASQUE armed bit
/// (`prefer_masque_effective`) and the congestion-driven ACK threshold
/// (`thr`/`do_ack`). Everything else in the snap is sensor context for telemetry.
pub(super) struct PolicyActuatorSnap {
    pub(super) ce_ratio_recent: f64,
    pub(super) thr: u64,
    pub(super) do_ack: bool,
    pub(super) prefer_masque_effective: bool,
}

impl AdaptiveControllerState {
    pub(super) fn new(cfg: &AdaptiveControllerConfig) -> Self {
        Self {
            ack_delay_ewma_us: 0.0,
            rtt_spikes: RttSpikes::default(),
            ack_delay_sample_count: 0,
            ect0: 0,
            ect1: 0,
            ce: 0,
            size: Hist::new(cfg.size_bins),
            iat: Hist::new(cfg.iat_bins),
            last_policy_change: crate::time_source::now_instant(),
            last_masque_hint: false,
            last_masque_hint_change: crate::time_source::now_instant(),
            prev_ect0: 0,
            prev_ect1: 0,
            prev_ce: 0,
            ce_short_ewma: 0.0,
            ce_long_ewma: 0.0,
            ack_delay_long_ewma_us: 0.0,
            max_pn_seen: 0,
            reorder_count: 0,
            pkt_count: 0,
            reorder_recent_count: 0.0,
            reorder_recent_packets: 0.0,
            reorder_window_updated_at: crate::time_source::now_instant(),
            last_intelligent_level: 0,
            last_intelligent_level_change: crate::time_source::now_instant(),
            size_profile_target: AdaptiveController::size_profile_target(cfg.size_bins),
            iat_profile_target: AdaptiveController::iat_profile_target(cfg.iat_bins),
        }
    }

    #[inline]
    pub(super) fn size_divergence(&mut self, decay: f64) -> f64 {
        decay_histogram_and_divergence(&mut self.size, &self.size_profile_target, decay)
    }

    #[inline]
    pub(super) fn iat_divergence(&mut self, decay: f64) -> f64 {
        decay_histogram_and_divergence(&mut self.iat, &self.iat_profile_target, decay)
    }
}

#[derive(Clone, Copy)]
pub(super) enum IntelligentTransitionReason {
    Loss,
    Jitter,
    Timeout,
    Retransmit,
    Probe,
}

impl IntelligentTransitionReason {
    pub(super) fn observe(self) {
        match self {
            Self::Loss => crate::optimize::telemetry::STEALTH_INTELLIGENT_REASON_LOSS.inc(),
            Self::Jitter => crate::optimize::telemetry::STEALTH_INTELLIGENT_REASON_JITTER.inc(),
            Self::Timeout => crate::optimize::telemetry::STEALTH_INTELLIGENT_REASON_TIMEOUT.inc(),
            Self::Retransmit => {
                crate::optimize::telemetry::STEALTH_INTELLIGENT_REASON_RETRANSMIT.inc()
            }
            Self::Probe => crate::optimize::telemetry::STEALTH_INTELLIGENT_REASON_PROBE.inc(),
        }
    }
}

pub(super) fn dominant_transition_reason(
    loss_pressure: f32,
    jitter_pressure: f32,
    timeout_pressure: f32,
    retransmit_pressure: f32,
    probe_pressure: f32,
) -> IntelligentTransitionReason {
    let mut best = (loss_pressure, IntelligentTransitionReason::Loss);
    for cand in [
        (jitter_pressure, IntelligentTransitionReason::Jitter),
        (timeout_pressure, IntelligentTransitionReason::Timeout),
        (retransmit_pressure, IntelligentTransitionReason::Retransmit),
        (probe_pressure, IntelligentTransitionReason::Probe),
    ] {
        if cand.0 > best.0 {
            best = cand;
        }
    }
    best.1
}

#[cfg(test)]
pub(super) fn apply_intelligent_level_hysteresis(
    previous_level: u8,
    target_level: u8,
    composite_pressure: f32,
    probe_pressure: f32,
    loss_pressure: f32,
    elapsed: Duration,
) -> u8 {
    apply_intelligent_level_hysteresis_with_probe_floor(
        previous_level,
        target_level,
        composite_pressure,
        probe_pressure,
        loss_pressure,
        elapsed,
        0,
    )
}

pub(super) fn apply_intelligent_level_hysteresis_with_probe_floor(
    previous_level: u8,
    target_level: u8,
    composite_pressure: f32,
    probe_pressure: f32,
    loss_pressure: f32,
    elapsed: Duration,
    probe_level: u8,
) -> u8 {
    let probe_level = probe_level.min(2);
    if probe_level > previous_level {
        return probe_level;
    }
    let target_level = target_level.max(probe_level);
    if (target_level > previous_level
        && elapsed >= Duration::from_millis(600)
        && (composite_pressure >= 0.42 || probe_pressure > 0.0))
        || (target_level < previous_level
            && elapsed >= Duration::from_millis(1800)
            && composite_pressure < 0.30
            // With a probe level the floor above decides, so its pressure must not hold more.
            && (probe_pressure == 0.0 || probe_level > 0)
            && loss_pressure < 0.025)
    {
        target_level
    } else {
        previous_level
    }
}
