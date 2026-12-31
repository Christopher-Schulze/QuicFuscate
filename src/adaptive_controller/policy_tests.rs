//! What moves the ACK threshold and the level, and above all what does not.

use super::*;
use crate::time_source::test_support::ManualTimeSource;
use crate::time_source::TimeSourceTestGuard;
use qf_transport_types::ControllerPermissions;

/// The transport side of one connection, on simulated time.
struct Path {
    controller: Arc<AdaptiveController>,
    hints: Arc<IntelligentLevelHints>,
    threshold: u64,
    writes: Vec<u64>,
    locked: bool,
    rtt: Option<RttObservation>,
}

impl TransportPolicyTarget for Path {
    fn controller_permissions(&self) -> ControllerPermissions {
        ControllerPermissions { ack_threshold: !self.locked }
    }

    fn ack_eliciting_threshold(&self) -> u64 {
        self.threshold
    }

    fn set_ack_eliciting_threshold(&mut self, threshold: u64) {
        self.threshold = threshold;
        self.writes.push(threshold);
    }

    fn rtt(&self) -> Option<RttObservation> {
        self.rtt
    }
}

impl Path {
    fn new(threshold: u64) -> Self {
        let hints = Arc::new(IntelligentLevelHints::new());
        Self {
            controller: AdaptiveController::new_with_level_hints(
                AdaptiveControllerConfig::default(),
                Arc::clone(&hints),
            ),
            hints,
            threshold,
            writes: Vec::new(),
            locked: false,
            rtt: None,
        }
    }

    /// One policy step of a connection that received `latest_ms` as its newest round trip.
    fn step(&mut self, latest_ms: Option<u64>) {
        if let Some(latest) = latest_ms.map(Duration::from_millis) {
            // RFC 9002 section 5.3
            self.rtt = Some(self.rtt.map_or(
                RttObservation { latest, smoothed: latest, variance: latest / 2 },
                |old| RttObservation {
                    latest,
                    smoothed: (old.smoothed * 7 + latest) / 8,
                    variance: (old.variance * 3 + old.smoothed.abs_diff(latest)) / 4,
                },
            ));
        }
        let controller = Arc::clone(&self.controller);
        controller.apply_policy(self);
    }

    fn level(&self) -> u32 {
        self.hints.effective_level()
    }
}

/// Policy steps are 100 ms apart, the cooldown between two changes is 300 ms.
const STEP: Duration = Duration::from_millis(100);

fn simulated_time() -> (Arc<ManualTimeSource>, TimeSourceTestGuard) {
    let time = ManualTimeSource::new(Instant::now(), std::time::SystemTime::now());
    let guard = crate::time_source::install_for_test(time.clone());
    (time, guard)
}

#[test]
fn the_threshold_moves_in_single_steps_from_the_value_in_effect() {
    let (time, _guard) = simulated_time();
    for start in [1, 2, 3, 8, 12] {
        let mut path = Path::new(start);
        path.step(Some(40));
        assert_eq!(path.threshold, start, "nothing changes before the cooldown");
        for _ in 0..60 {
            time.advance(STEP);
            path.step(Some(40));
        }
        assert_eq!(path.threshold, 8, "a clean path from {start}");
        let mut expected = start;
        for write in &path.writes {
            expected = if expected < 8 { expected + 1 } else { expected - 1 };
            assert_eq!(*write, expected, "from {start}");
        }
    }
}

#[test]
fn a_lock_keeps_the_value_and_nothing_is_carried_over_to_the_unlock() {
    let (time, _guard) = simulated_time();
    let mut path = Path::new(3);
    path.locked = true;
    for _ in 0..50 {
        time.advance(STEP);
        path.step(Some(40));
    }
    assert_eq!((path.threshold, path.writes.len()), (3, 0));
    path.locked = false;
    path.step(Some(40));
    assert_eq!(path.writes, [4], "the first change starts at the locked value");
}

/// How long this endpoint waited before its own ACKs is its own doing.
#[test]
fn the_own_ack_delay_changes_nothing() {
    let (time, _guard) = simulated_time();
    let run = |delay_us: Option<u64>| {
        let mut path = Path::new(2);
        for _ in 0..80 {
            time.advance(STEP);
            if let Some(delay) = delay_us {
                path.controller.on_ack(delay, &[]);
            }
            path.step(Some(40));
        }
        (path.writes.clone(), path.level())
    };
    let without = run(None);
    for delay in [500, 1_000, 3_000, 5_000, 10_000, 25_000, 400_000] {
        assert_eq!(run(Some(delay)), without, "{delay} us");
    }
}

#[test]
fn round_trips_far_outside_their_range_tighten_the_acks_and_then_fade() {
    let (time, _guard) = simulated_time();
    let mut path = Path::new(8);
    for _ in 0..40 {
        time.advance(STEP);
        path.step(Some(40));
    }
    assert_eq!(path.threshold, 8);
    // Bursts of delay between ordinary round trips.
    for _ in 0..12 {
        for latest in [900, 40, 40, 40] {
            time.advance(STEP);
            path.step(Some(latest));
        }
    }
    assert!(path.threshold < 8, "outliers must have an effect: {}", path.threshold);
    assert!(path.level() <= 1);
    for _ in 0..400 {
        time.advance(STEP);
        path.step(Some(40));
    }
    assert_eq!((path.threshold, path.level()), (8, 0), "back to normal after 40 quiet seconds");
}

/// A steady path is clean, however long it is.
#[test]
fn a_long_but_steady_path_is_treated_like_a_short_one() {
    let (time, _guard) = simulated_time();
    for rtt in [1, 40, 250, 600] {
        let mut path = Path::new(2);
        for index in 0..80 {
            time.advance(STEP);
            path.step(Some(rtt + index % 3));
        }
        assert_eq!((path.threshold, path.level()), (8, 0), "{rtt} ms");
    }
}

/// Every cancelled request resets a stream.
#[test]
fn ordinary_resets_never_raise_the_level_or_the_ack_rate() {
    let (time, _guard) = simulated_time();
    let mut path = Path::new(8);
    for _ in 0..100 {
        time.advance(STEP);
        path.controller.on_peer_reset();
        path.step(Some(40));
        assert_eq!(path.level(), 0);
    }
    assert!(path.writes.is_empty());
    assert!(path.hints.prefer_masque(), "a reset still counts for the MASQUE preference");
    for _ in 0..10 {
        time.advance(STEP);
        path.step(Some(40));
    }
    assert!(!path.hints.prefer_masque(), "and only as long as it is recent");
}

/// Two connections of one process: what happens on one is unknown to the other.
#[test]
fn connections_do_not_see_each_other() {
    let (time, _guard) = simulated_time();
    let run = |disturb: bool| {
        let (mut quiet, mut busy) = (Path::new(4), Path::new(4));
        for index in 0..120u64 {
            time.advance(STEP);
            if disturb {
                busy.controller.on_peer_reset();
                busy.controller.on_ecn_update(0, 0, index * 10);
                busy.hints.set_probe_level(2);
                busy.step(Some(if index % 4 == 0 { 900 } else { 40 }));
            }
            quiet.step(Some(40));
        }
        assert_eq!(busy.level() == 2, disturb);
        (quiet.writes.clone(), quiet.level(), quiet.hints.prefer_masque())
    };
    assert_eq!(run(true), run(false));
}

/// The probe level leads, and once it is gone the controller lets go as well.
#[test]
fn the_level_follows_the_probe_level_in_both_directions() {
    let (time, _guard) = simulated_time();
    let mut path = Path::new(8);
    for (probe_level, expected) in [(0, 0), (1, 1), (2, 2), (1, 1), (0, 0)] {
        path.hints.set_probe_level(probe_level);
        for _ in 0..30 {
            time.advance(STEP);
            path.step(Some(40));
        }
        assert_eq!(path.level(), expected, "probe level {probe_level}");
    }
    assert!(path.writes.is_empty(), "a level alone never changes the ACK rate");
}

/// More polls between two steps are no more observations.
#[test]
fn an_unchanged_round_trip_is_counted_once() {
    let mut spikes = RttSpikes::default();
    let quiet = RttObservation {
        latest: Duration::from_millis(40),
        smoothed: Duration::from_millis(40),
        variance: Duration::from_millis(2),
    };
    let spike = RttObservation { latest: Duration::from_millis(400), ..quiet };
    assert!(!spikes.observe(Some(spike), Duration::ZERO), "the first sample has no range yet");
    assert!(!spikes.observe(Some(quiet), Duration::ZERO));
    assert!(spikes.observe(Some(spike), Duration::ZERO));
    for _ in 0..10 {
        assert!(!spikes.observe(Some(spike), Duration::ZERO));
    }
    assert_eq!(spikes.weight(), 1.0);
    assert!(!spikes.observe(None, Duration::from_secs(6)), "a new path starts without a range");
    assert_eq!(spikes.weight(), 0.0);
    // Exactly at the limit is still ordinary.
    let limit = RttObservation { latest: Duration::from_millis(52), ..quiet };
    spikes.observe(Some(quiet), Duration::ZERO);
    assert!(!spikes.observe(Some(limit), Duration::ZERO));
}

/// Two histograms can differ by at most 2 ln 2, so the sum in `reality_armed` never exceeds
/// its limit of 1.6. The signal is inert until it gets a reachable, measured limit.
#[test]
fn the_histogram_signal_stays_below_its_limit() {
    let bins = 16;
    let mut far = vec![0u64; bins];
    far[bins - 1] = 1_000_000;
    let mut near = vec![0.0; bins];
    near[0] = 1.0;
    let divergence = histogram::jensen_shannon_divergence(&far, 1_000_000, &near);
    assert!((divergence - std::f64::consts::LN_2).abs() < 1e-6, "{divergence}");
    assert!(2.0 * divergence < 1.6);
}
