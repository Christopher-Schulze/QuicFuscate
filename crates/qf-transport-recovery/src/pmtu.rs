//! DPLPMTUD state machine for the transport recovery boundary.

use std::time::{Duration, Instant};

use super::PmtuPolicy;

/// Time between two probes of the first search. A single lost packet would otherwise cost a whole probe interval, in which
/// full-size packets of a tunnel do not fit into a datagram.
const SEARCH_INTERVAL: Duration = Duration::from_secs(1);
/// Lost probes of one size that prove it too large (MAX_PROBES in RFC 8899, section 5.1.2).
const MOST_LOST_PROBES: u32 = 3;

/// DPLPMTUD (RFC 8899) state for packetization-layer MTU discovery.
///
/// Probes the path MTU by sending padded PING packets at increasing sizes.
/// Uses bounded binary search between the configured minimum and maximum.
/// Black hole detection falls back to the configured safe minimum.
#[derive(Clone, Debug)]
pub struct PmtuState {
    /// Current confirmed MTU (starts at PMTU_MIN).
    confirmed_mtu: usize,
    /// Current probe target (binary search between confirmed and max).
    probe_target: usize,
    /// Whether a probe is in flight (and its size).
    probe_in_flight: Option<usize>,
    /// Timestamp of the last probe send.
    last_probe_sent: Option<Instant>,
    /// First unacknowledged packet above the safe floor. Later sends must not
    /// move this timestamp or a continuously black-holed path would never age.
    above_floor_unacked_since: Option<Instant>,
    /// Lost probes of the current size.
    lost_probes: u32,
    /// The first search, until it has found the limit of the path.
    searching: bool,
    /// Smallest size that failed in it.
    too_large: Option<usize>,
    /// Whether DPLPMTUD is enabled.
    enabled: bool,
    min_mtu: usize,
    max_mtu: usize,
    probe_interval: Duration,
    black_hole_timeout: Duration,
}

impl PmtuState {
    /// Creates PMTU state from a validated DPLPMTUD policy.
    pub fn new(enabled: bool, policy: PmtuPolicy) -> Result<Self, qf_error::ConnectionError> {
        let policy = policy.validate()?;
        Ok(Self {
            confirmed_mtu: policy.min_mtu,
            probe_target: if enabled { policy.max_mtu } else { policy.min_mtu },
            probe_in_flight: None,
            last_probe_sent: None,
            above_floor_unacked_since: None,
            lost_probes: 0,
            searching: true,
            too_large: None,
            enabled,
            min_mtu: policy.min_mtu,
            max_mtu: policy.max_mtu,
            probe_interval: policy.probe_interval,
            black_hole_timeout: policy.black_hole_timeout,
        })
    }

    /// Returns the current effective MTU (confirmed, not probe target).
    pub fn effective_mtu(&self) -> usize {
        self.confirmed_mtu
    }

    /// Returns the configured safe MTU floor used for packetization.
    pub fn min_mtu(&self) -> usize {
        self.min_mtu
    }

    /// Sets the confirmed MTU for the root compatibility test harness.
    #[cfg(any(test, feature = "rust-tests"))]
    #[doc(hidden)]
    pub fn set_confirmed_mtu_for_test(&mut self, confirmed_mtu: usize) {
        self.confirmed_mtu = confirmed_mtu.clamp(self.min_mtu, self.max_mtu);
    }

    /// Returns true if a DPLPMTUD probe should be sent now.
    pub fn should_send_probe(&self, now: Instant) -> bool {
        if !self.enabled {
            return false;
        }
        if self.probe_in_flight.is_some() {
            return false;
        }
        if self.probe_target <= self.confirmed_mtu {
            return false;
        }
        match self.last_probe_sent {
            Some(last) => now.saturating_duration_since(last) >= self.probe_spacing(),
            None => true,
        }
    }

    fn probe_spacing(&self) -> Duration {
        if self.searching {
            self.probe_interval.min(SEARCH_INTERVAL)
        } else {
            self.probe_interval
        }
    }

    /// Returns whether a PMTU probe can bypass a closed congestion gate.
    ///
    /// RFC 8899 requires probes that are not congestion-controlled to be
    /// separated by at least one RTT. The caller still tracks an emitted probe
    /// as ack-eliciting, but only this interval makes the bypass safe.
    #[doc(hidden)]
    pub fn can_bypass_congestion(&self, rtt: Duration) -> bool {
        self.probe_spacing() >= rtt
    }

    /// Record that a probe of `size` bytes was sent.
    pub fn on_probe_sent(&mut self, size: usize, now: Instant) {
        if size <= self.confirmed_mtu || size > self.max_mtu {
            return;
        }
        self.probe_in_flight = Some(size);
        self.last_probe_sent = Some(now);
    }

    /// Record that a probe was ACKed - confirm the MTU.
    pub fn on_probe_acked(&mut self, _now: Instant) {
        if let Some(size) = self.probe_in_flight.take() {
            self.confirmed_mtu = size.clamp(self.min_mtu, self.max_mtu);
            // A larger path may appear later, so only the first search trusts what has failed.
            let upper = self.too_large.filter(|_| self.searching).unwrap_or(self.max_mtu);
            self.probe_target = midpoint(self.confirmed_mtu, upper);
            self.lost_probes = 0;
            if self.probe_target == self.confirmed_mtu {
                self.probe_target = self.max_mtu;
                self.searching = false;
            }
        }
        self.above_floor_unacked_since = None;
    }

    /// Record that a probe was lost. In the first search a size has to fail several times before a smaller one is tried,
    /// because a lossy path drops probes of every size.
    pub fn on_probe_lost(&mut self) {
        if let Some(size) = self.probe_in_flight.take() {
            self.lost_probes += 1;
            if self.searching && self.lost_probes < MOST_LOST_PROBES {
                return;
            }
            self.lost_probes = 0;
            self.too_large = Some(size);
            let next_target = midpoint(self.confirmed_mtu, size.min(self.max_mtu));
            self.probe_target = if next_target <= self.confirmed_mtu {
                self.searching = false;
                self.max_mtu
            } else {
                next_target
            };
        }
    }

    /// Apply an external packet-too-big report (nested carrier reject or a
    /// real ICMP PTB): cap the confirmed MTU at the signaled ceiling even
    /// below the probing floor. The signal is authoritative — the path just
    /// failed to carry the packet — so probing above the ceiling is
    /// pointless until the carrier reports a larger budget again.
    /// Returns the confirmed MTU after the cap.
    pub fn apply_ptb(&mut self, ceiling: usize) -> usize {
        self.confirmed_mtu = self.confirmed_mtu.min(ceiling);
        self.probe_target = self.probe_target.min(self.confirmed_mtu.max(self.min_mtu));
        self.probe_in_flight = None;
        self.above_floor_unacked_since = None;
        self.confirmed_mtu
    }

    /// Lift a previously applied PTB cap when the carrier advertises a
    /// larger budget again. Only raises `probe_target` so the regular probe
    /// interval re-discovers the MTU instead of trusting the budget blindly.
    pub fn relax_ptb(&mut self, ceiling: usize) {
        if ceiling > self.probe_target {
            self.probe_target = ceiling.min(self.max_mtu);
        }
    }

    /// Check for black hole (no ACKs for extended period).
    /// Returns true if MTU should be reset to minimum.
    pub fn check_black_hole(&self, now: Instant) -> bool {
        self.enabled
            && self.confirmed_mtu > self.min_mtu
            && self
                .above_floor_unacked_since
                .is_some_and(|sent| now.saturating_duration_since(sent) > self.black_hole_timeout)
    }

    /// Reset to minimum MTU (black hole detected).
    pub fn reset_to_minimum(&mut self, now: Instant) {
        self.confirmed_mtu = self.min_mtu;
        self.probe_target =
            self.min_mtu.saturating_add(self.max_mtu.saturating_sub(self.min_mtu) / 4);
        self.probe_in_flight = None;
        self.searching = false;
        self.last_probe_sent = Some(now);
        self.above_floor_unacked_since = None;
    }

    /// Records the first packet that exercises capacity above the safe floor.
    pub fn on_packet_sent(&mut self, packet_size: usize, now: Instant) {
        if self.confirmed_mtu > self.min_mtu && packet_size > self.min_mtu {
            self.above_floor_unacked_since.get_or_insert(now);
        }
    }

    /// Records only ACKs that prove capacity above the safe floor remains usable.
    pub fn on_packet_acked(&mut self, packet_size: usize, _now: Instant) {
        if packet_size > self.min_mtu {
            self.above_floor_unacked_since = None;
        }
    }

    /// Returns the probe size to send (or None if no probe needed).
    pub fn probe_size(&self) -> Option<usize> {
        if self.enabled && self.probe_in_flight.is_none() && self.probe_target > self.confirmed_mtu
        {
            Some(self.probe_target)
        } else {
            None
        }
    }

    /// Returns the current probe target regardless of whether a probe is in flight.
    pub fn probe_target(&self) -> Option<usize> {
        if self.enabled && self.probe_target > self.confirmed_mtu {
            Some(self.probe_target)
        } else {
            None
        }
    }

    /// Returns true if DPLPMTUD is enabled.
    pub fn enabled(&self) -> bool {
        self.enabled
    }
}

#[inline]
fn midpoint(lower: usize, upper: usize) -> usize {
    lower.saturating_add(upper.saturating_sub(lower) / 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_rejects_invalid_policy() {
        let policy = PmtuPolicy { min_mtu: 1199, ..PmtuPolicy::default() };

        let error = PmtuState::new(true, policy).expect_err("invalid PMTU policy must be rejected");

        assert!(matches!(error, qf_error::ConnectionError::Transport(_)));
    }

    #[test]
    fn earlier_probe_time_is_deterministic_and_does_not_panic() {
        let start = Instant::now();
        let mut state = PmtuState::new(true, PmtuPolicy::default()).expect("valid PMTU policy");
        state.on_probe_sent(1500, start);

        assert!(!state.should_send_probe(start - Duration::from_secs(1)));
    }

    #[test]
    fn pmtu_arithmetic_stays_within_validated_bounds() {
        let policy =
            PmtuPolicy { min_mtu: 1200, max_mtu: u16::MAX as usize, ..PmtuPolicy::default() };
        let start = Instant::now();
        let mut state = PmtuState::new(true, policy).expect("valid PMTU policy");

        state.on_probe_sent(policy.max_mtu, start);
        state.on_probe_acked(start);
        assert!(state.effective_mtu() <= policy.max_mtu);
        assert!(state.probe_target().is_none());

        state.reset_to_minimum(start);
        assert!(state
            .probe_target()
            .is_some_and(|target| { target >= policy.min_mtu && target <= policy.max_mtu }));
    }

    /// Runs the first minute over a path that carries `limit` bytes and loses the probes that `is_lost` names.
    fn search(limit: usize, is_lost: impl Fn(u32) -> bool) -> (PmtuState, u32, Duration) {
        let policy = PmtuPolicy { min_mtu: 1280, max_mtu: 1500, ..PmtuPolicy::default() };
        let start = Instant::now();
        let mut state = PmtuState::new(true, policy).expect("valid PMTU policy");
        let (mut probes, mut found) = (0, Duration::ZERO);
        for step in 0..590 {
            let passed = Duration::from_millis(step * 100);
            if !state.should_send_probe(start + passed) {
                continue;
            }
            let size = state.probe_size().expect("a due probe has a size");
            state.on_probe_sent(size, start + passed);
            if size > limit || is_lost(probes) {
                state.on_probe_lost();
            } else {
                state.on_probe_acked(start + passed);
                found = passed;
            }
            probes += 1;
        }
        (state, probes, found)
    }

    #[test]
    fn a_lost_probe_costs_a_second_and_not_the_whole_interval() {
        let (state, probes, found) = search(1500, |_| false);
        assert_eq!((state.effective_mtu(), probes, found), (1500, 1, Duration::ZERO));
        let (state, probes, found) = search(1500, |probe| probe < 2);
        assert_eq!((state.effective_mtu(), probes, found), (1500, 3, Duration::from_secs(2)));
    }

    #[test]
    fn the_first_search_finds_the_limit_within_a_minute_and_then_rests() {
        for limit in [1280, 1350, 1400, 1492] {
            let (state, probes, found) = search(limit, |_| false);
            assert_eq!(state.effective_mtu(), limit);
            assert!(found < Duration::from_secs(30), "{limit}: {found:?}");
            assert!(probes <= 27, "{limit}: {probes}");
            assert!(!state.searching, "{limit}");
        }
    }

    #[test]
    fn apply_ptb_caps_confirmed_mtu_below_probing_floor() {
        let policy = PmtuPolicy { min_mtu: 1280, max_mtu: 1500, ..PmtuPolicy::default() };
        let start = Instant::now();
        let mut state = PmtuState::new(true, policy).expect("valid PMTU policy");
        state.on_probe_sent(1500, start);
        state.on_probe_acked(start);
        assert_eq!(state.effective_mtu(), 1500);

        // A carrier reject at 1200 is authoritative even below min_mtu:
        // the path demonstrably cannot carry more, so confirmation follows.
        let capped = state.apply_ptb(1200);
        assert_eq!(capped, 1200);
        assert_eq!(state.effective_mtu(), 1200);
        // Probes may still climb back to the policy floor, but never above
        // it: a rejected probe re-applies the PTB and leaves data small.
        assert_eq!(state.probe_target(), Some(1280));
        assert_eq!(state.probe_size(), Some(1280));
    }

    #[test]
    fn relax_ptb_reopens_measured_probe_growth() {
        let policy = PmtuPolicy { min_mtu: 1280, max_mtu: 1500, ..PmtuPolicy::default() };
        let mut state = PmtuState::new(true, policy).expect("valid PMTU policy");
        state.apply_ptb(1200);

        state.relax_ptb(1400);
        assert_eq!(
            state.probe_target(),
            Some(1400),
            "a grown carrier budget must let probes rediscover the MTU"
        );
        assert_eq!(state.effective_mtu(), 1200, "relax must not trust blindly");

        // A smaller budget never shrinks the probe target again here; the
        // PTB path itself owns downward moves.
        state.relax_ptb(1100);
        assert_eq!(state.probe_target(), Some(1400));
    }
}
