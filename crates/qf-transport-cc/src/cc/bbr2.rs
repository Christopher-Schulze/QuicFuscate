//! BBR v2 congestion control (IETF draft-ietf-ccwg-bbr).
//!
//! Loss-aware, model-based congestion control with 4-state machine
//! (Startup/Drain/ProbeBW/ProbeRTT). Standalone implementation following
//! the IETF specification - no external crate dependency.
//!
//! Reference: <https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/>

use core::cmp::{max, min};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    configured_min_rtt_window_with_snapshot, delivery_rate::FlightLimit, has_any_queue,
    rate_window, rtt_has_grown, AckAggregation, CongestionController, PathChangeEvent,
    PathChangeKind, QueueWatch, RoundLoss, SendUse, ACK_ROOM_PACKETS, LOSS_SAMPLE_PACKETS,
    MIN_RATE_WINDOW,
};

// ---------------------------------------------------------------------------
// Constants (from IETF draft-ietf-ccwg-bbr-04)
// ---------------------------------------------------------------------------

/// Startup pacing gain (probe aggressively for bandwidth).
const STARTUP_PACING_GAIN: f64 = 2.77;
/// Startup cwnd gain.
const STARTUP_CWND_GAIN: f64 = 2.0;
/// Drain pacing gain (evacuate queue after startup).
const DRAIN_PACING_GAIN: f64 = 0.35;
/// Number of rounds without 25% BW growth before exiting Startup.
const FULL_BW_ROUNDS: u32 = 3;
/// Growth threshold for full-bandwidth detection.
const FULL_BW_THRESH: f64 = 1.25;
/// Loss rate threshold for early Startup exit (2%).
const STARTUP_LOSS_THRESH: f64 = 0.02;
/// ProbeBW UP phase pacing gain.
const PROBE_BW_UP_GAIN: f64 = 1.25;
/// ProbeBW DOWN phase pacing gain.
const PROBE_BW_DOWN_GAIN: f64 = 0.90;
/// Round trips after which DOWN ends although data of the probe is still in the queue.
const DOWN_ROUNDS: u32 = 8;
/// ProbeBW CRUISE phase pacing gain.
const PROBE_BW_CRUISE_GAIN: f64 = 1.0;
/// ProbeBW UP phase cwnd gain (headroom for probing).
const PROBE_BW_UP_CWND_GAIN: f64 = 2.25;
/// Default cwnd gain for non-UP phases.
const DEFAULT_CWND_GAIN: f64 = 2.0;
/// ProbeRTT pacing gain.
const PROBE_RTT_PACING_GAIN: f64 = 0.75;
/// ProbeRTT cwnd gain.
const PROBE_RTT_CWND_GAIN: f64 = 0.5;
/// ProbeRTT minimum duration.
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
/// Minimum pipe cwnd in MSS units.
const MIN_PIPE_CWND_PKTS: usize = 4;
/// EWMA decay for loss tracking.
const LOSS_ALPHA: f32 = 0.1;
/// Most loss that a probe makes up for.
const MOST_STEADY_LOSS: f64 = 0.5;
/// Loss discount factor for conservative BW estimate.
const LOSS_BW_DISCOUNT: f64 = 0.3;
const INITIAL_RTT: Duration = Duration::from_millis(100);

// ---------------------------------------------------------------------------
// State machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Startup,
    Drain,
    ProbeBW(ProbeBwPhase),
    ProbeRTT,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeBwPhase {
    /// Probe for more bandwidth with elevated pacing gain.
    Up,
    /// Drain any queue built during Up.
    Down,
    /// Steady state with neutral pacing gain (cycles 2-7).
    Cruise,
}

// ---------------------------------------------------------------------------
// Windowed max bandwidth filter
// ---------------------------------------------------------------------------

/// Tracks the maximum bandwidth over a sliding window of rounds.
struct MaxBwFilter {
    /// Ring buffer of (round, bandwidth) samples.
    samples: [(u64, u64); 10],
    /// Write index.
    idx: usize,
}

impl MaxBwFilter {
    fn new() -> Self {
        Self { samples: [(0, 0); 10], idx: 0 }
    }

    /// Record a new bandwidth sample at the given round. A round keeps its largest sample.
    fn update(&mut self, round: u64, bw: u64) {
        let latest = &mut self.samples[(self.idx + 9) % 10];
        if latest.0 == round {
            latest.1 = latest.1.max(bw);
            return;
        }
        self.samples[self.idx] = (round, bw);
        self.idx = (self.idx + 1) % self.samples.len();
    }

    /// Return the maximum bandwidth within `window` rounds of `current_round`.
    fn max_within(&self, current_round: u64, window: u64) -> u64 {
        let cutoff = current_round.saturating_sub(window);
        self.samples.iter().filter(|(r, _)| *r >= cutoff).map(|(_, bw)| *bw).max().unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// BBR2 controller
// ---------------------------------------------------------------------------

/// BBR v2 congestion controller (IETF draft-ietf-ccwg-bbr).
pub struct Bbr2 {
    // State machine
    state: State,
    // Congestion window and flight
    cwnd: usize,
    /// Least window outside ProbeRTT. Below one ACK of the receiver every round would wait for
    /// the delay timer there.
    window_floor: usize,
    /// Floor that the window regains by slow start after persistent congestion.
    restored_floor: usize,
    /// Bytes sent since that restart whose ACK may still raise the floor.
    sent_since_restart: usize,
    bytes_in_flight: usize,
    mss: usize,
    // Pacing
    pacing_rate: u64,
    startup_pacing_floor: u64,
    pacing_gain: f64,
    cwnd_gain: f64,
    // Bandwidth model
    max_bw_filter: MaxBwFilter,
    max_bw: u64,
    /// Since the last bandwidth sample.
    sample_use: SendUse,
    /// Since the last probe for bandwidth.
    cycle_use: SendUse,
    queue_watch: QueueWatch,
    /// Minimum RTT that a queue of several cycles called into question.
    doubted_min_rtt: Option<Duration>,
    /// A measurement that confirmed the minimum RTT answers all doubts until then.
    trusted_until: Option<Instant>,
    /// Expired minimum RTT. The model keeps it until ProbeRTT has emptied the queue, because the
    /// sample that replaces it could contain a standing queue.
    expired_min_rtt: Option<Duration>,
    /// Smallest RTT while the window is reduced to measure it.
    probed_min_rtt: Option<Duration>,
    // RTT tracking
    min_rtt: Duration,
    /// No round trip was measured yet, so the minimum is only assumed.
    min_rtt_assumed: bool,
    rtt: Duration,
    /// EWMA RTT variance propagated from recovery (RFC 6298 `rttvar`).
    rtt_var: Duration,
    min_rtt_stamp: Instant,
    min_rtt_window: Duration,
    min_rtt_expired: bool,
    // Loss tracking (dual-timescale EWMA)
    loss_acked: f32,
    loss_lost: f32,
    round_loss: RoundLoss,
    // Delivery tracking
    delivered: u64,
    delivered_time: Instant,
    /// Bytes acknowledged since `delivered_time`.
    rate_window_acked: u64,
    rate_window: Duration,
    flights: FlightLimit,
    app_limited: u64,
    // Round counting
    sent_bytes: u64,
    next_round_sent_bytes: u64,
    round_count: u64,
    round_start: bool,
    // Startup exit detection
    full_bw_reached: bool,
    full_bw_count: u32,
    full_bw: u64,
    /// The next check waits until everything in flight now is acknowledged.
    full_bw_check_at: u64,
    /// What was sent since the last check.
    round_use: SendUse,
    // ProbeBW cycling
    cycle_count: u32,
    /// Acknowledged and lost bytes at the steady speed between two probes.
    cruise_answers: [usize; 2],
    /// Share of packets that the path lost there.
    steady_loss: f64,
    cycle_stamp: Instant,
    // ProbeRTT
    probe_rtt_done_stamp: Option<Instant>,
    prior_cwnd: usize,
    // Misc
    idle_restart: bool,
    ack_epoch_acked: usize,
    extra_acked: usize,
    aggregation: AckAggregation,
    // FEC callbacks
    fec_on_sent: Option<Arc<dyn Fn(u64, usize) + Send + Sync>>,
    fec_on_lost: Option<Arc<dyn Fn(u64, usize) + Send + Sync>>,
}

impl Bbr2 {
    fn startup_pacing_rate(cwnd: usize, rtt: Duration, pacing_gain: f64) -> u64 {
        let rtt_seconds = rtt.max(Duration::from_millis(1)).as_secs_f64();
        ((cwnd as f64 / rtt_seconds) * pacing_gain).clamp(1.0, u64::MAX as f64) as u64
    }

    /// Create a new BBR2 controller with the given initial window and MSS.
    pub fn new(initial_cwnd: usize, mss: usize) -> Self {
        let environment = qf_common::env_utils::EnvSnapshot::capture();
        Self::new_with_snapshot(initial_cwnd, mss, &environment)
    }

    pub(crate) fn new_with_snapshot(
        initial_cwnd: usize,
        mss: usize,
        environment: &qf_common::env_utils::EnvSnapshot,
    ) -> Self {
        Self::new_with_snapshot_and_clock(
            initial_cwnd,
            mss,
            environment,
            &qf_common::time_source::ProtocolClock::default(),
        )
    }

    pub(crate) fn new_with_snapshot_and_clock(
        initial_cwnd: usize,
        mss: usize,
        environment: &qf_common::env_utils::EnvSnapshot,
        clock: &qf_common::time_source::ProtocolClock,
    ) -> Self {
        let now = clock.now();
        let mss = mss.max(1);
        let startup_pacing_floor =
            Self::startup_pacing_rate(initial_cwnd, INITIAL_RTT, STARTUP_PACING_GAIN);
        Self {
            state: State::Startup,
            cwnd: initial_cwnd,
            window_floor: initial_cwnd.max(MIN_PIPE_CWND_PKTS * mss),
            restored_floor: initial_cwnd.max(MIN_PIPE_CWND_PKTS * mss),
            sent_since_restart: 0,
            bytes_in_flight: 0,
            mss,
            pacing_rate: startup_pacing_floor,
            startup_pacing_floor,
            pacing_gain: STARTUP_PACING_GAIN,
            cwnd_gain: STARTUP_CWND_GAIN,
            max_bw_filter: MaxBwFilter::new(),
            max_bw: 0,
            sample_use: SendUse::new(now),
            cycle_use: SendUse::new(now),
            queue_watch: QueueWatch::new(now),
            doubted_min_rtt: None,
            trusted_until: None,
            expired_min_rtt: None,
            probed_min_rtt: None,
            min_rtt: INITIAL_RTT,
            min_rtt_assumed: true,
            rtt: INITIAL_RTT,
            rtt_var: Duration::ZERO,
            min_rtt_stamp: now,
            min_rtt_window: configured_min_rtt_window_with_snapshot(environment),
            min_rtt_expired: false,
            loss_acked: 0.0,
            loss_lost: 0.0,
            round_loss: RoundLoss::default(),
            delivered: 0,
            delivered_time: now,
            rate_window_acked: 0,
            rate_window: MIN_RATE_WINDOW,
            flights: FlightLimit::new(now),
            app_limited: 0,
            sent_bytes: 0,
            next_round_sent_bytes: 0,
            round_count: 0,
            round_start: false,
            full_bw_reached: false,
            full_bw_count: 0,
            full_bw: 0,
            full_bw_check_at: 0,
            round_use: SendUse::new(now),
            cycle_count: 0,
            cruise_answers: [0; 2],
            steady_loss: 0.0,
            cycle_stamp: now,
            probe_rtt_done_stamp: None,
            prior_cwnd: 0,
            idle_restart: false,
            ack_epoch_acked: 0,
            extra_acked: 0,
            aggregation: AckAggregation::new(now),
            fec_on_sent: None,
            fec_on_lost: None,
        }
    }

    #[cfg(test)]
    fn set_pacing_rate(&mut self, rate: u64) {
        self.pacing_rate = rate;
    }

    fn min_pipe_cwnd(&self) -> usize {
        MIN_PIPE_CWND_PKTS * self.mss
    }

    /// Minimum RTT that the model builds on.
    fn model_rtt(&self) -> Duration {
        self.expired_min_rtt.unwrap_or(self.min_rtt)
    }

    /// Bandwidth-delay product.
    fn bdp(&self) -> usize {
        (self.max_bw as f64 * self.model_rtt().as_secs_f64()) as usize
    }

    /// Mark the minimum-RTT sample stale without exposing an unbounded BDP.
    fn refresh_min_rtt_window(&mut self, now: Instant) -> bool {
        if self.min_rtt_expired {
            return true;
        }
        if now.saturating_duration_since(self.min_rtt_stamp) < self.min_rtt_window {
            return false;
        }
        self.min_rtt_expired = true;
        true
    }

    /// Inflight target for the current state.
    fn target_inflight(&self) -> usize {
        let bdp = self.bdp();
        // After persistent congestion the window first has to grow back.
        let ack_room =
            if self.window_floor < self.restored_floor { 0 } else { ACK_ROOM_PACKETS * self.mss };
        let room = self.extra_acked.min(self.mss * 4) + ack_room;
        max(
            self.aggregation.widen((bdp as f64 * self.cwnd_gain) as usize, bdp, self.mss) + room,
            self.min_pipe_cwnd(),
        )
    }

    /// Current loss rate [0.0, 1.0].
    fn current_loss_rate(&self) -> f64 {
        let total = self.loss_acked + self.loss_lost;
        if total <= f32::EPSILON {
            0.0
        } else {
            (self.loss_lost / total).clamp(0.0, 1.0) as f64
        }
    }

    // -----------------------------------------------------------------------
    // Rate sampling
    // -----------------------------------------------------------------------

    fn compute_delivery_rate(&self, acked_bytes: u64, now: Instant) -> u64 {
        if now <= self.delivered_time {
            return self.max_bw;
        }
        let elapsed = now.duration_since(self.delivered_time).as_secs_f64();
        if elapsed > 0.0 {
            (acked_bytes as f64 / elapsed).max(0.0) as u64
        } else {
            self.max_bw
        }
    }

    // -----------------------------------------------------------------------
    // Model update (BBRUpdateModelAndState)
    // -----------------------------------------------------------------------

    fn update_bandwidth(&mut self, delivery_rate: u64) {
        self.max_bw_filter.update(self.round_count, delivery_rate);
        self.max_bw = self.max_bw_filter.max_within(self.round_count, 10);
    }

    fn check_full_bw_reached(&mut self, now: Instant) {
        if self.full_bw_reached || self.delivered < self.full_bw_check_at {
            return;
        }
        self.full_bw_check_at = self.delivered + self.bytes_in_flight as u64;
        let quiet = self.round_use.is_quiet(self.pacing_rate, now);
        self.round_use = SendUse::new(now);
        if quiet {
            // Such a round measures the application. Leaving Startup on it would freeze the rate
            // at that trickle.
            return;
        }
        let delivery_rate = self.max_bw;
        if delivery_rate as f64 >= self.full_bw as f64 * FULL_BW_THRESH {
            self.full_bw = delivery_rate;
            self.full_bw_count = 0;
        } else {
            self.full_bw_count += 1;
            if self.full_bw_count >= FULL_BW_ROUNDS {
                self.full_bw_reached = true;
            }
        }
    }

    /// Whether the loss of this round ends Startup: at once if the queue overflows, else when the bandwidth has nearly stopped
    /// to grow.
    fn check_startup_high_loss(&self) -> bool {
        let loses = self.round_loss.share(self.mss).is_some_and(|loss| loss > STARTUP_LOSS_THRESH);
        self.round_loss.overflows(self.mss) || loses && self.full_bw_count + 1 >= FULL_BW_ROUNDS
    }

    /// Gain of a probe. What the path loses at a steady speed would hide the bandwidth that the probe finds, so it sends
    /// that on top. Loss that only the probe causes comes from a full queue and adds nothing.
    fn probe_gain(&self) -> f64 {
        PROBE_BW_UP_GAIN / (1.0 - self.steady_loss.min(MOST_STEADY_LOSS))
    }

    // -----------------------------------------------------------------------
    // State transitions
    // -----------------------------------------------------------------------

    fn enter_drain(&mut self, now: Instant) {
        self.cycle_stamp = now;
        self.state = State::Drain;
        self.pacing_gain = DRAIN_PACING_GAIN;
        self.cwnd_gain = STARTUP_CWND_GAIN;
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.state = State::ProbeBW(ProbeBwPhase::Cruise);
        self.pacing_gain = PROBE_BW_CRUISE_GAIN;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
        self.cycle_count = 0;
        self.cycle_stamp = now;
    }

    fn enter_probe_rtt(&mut self) {
        self.state = State::ProbeRTT;
        self.pacing_gain = PROBE_RTT_PACING_GAIN;
        self.cwnd_gain = PROBE_RTT_CWND_GAIN;
        self.prior_cwnd = self.cwnd;
        self.probe_rtt_done_stamp = None;
        self.probed_min_rtt = None;
    }

    fn update_state_machine(&mut self, now: Instant) {
        let min_rtt_expired = self.refresh_min_rtt_window(now);
        match self.state {
            State::Startup => {
                if self.full_bw_reached || self.check_startup_high_loss() {
                    self.enter_drain(now);
                }
            }
            State::Drain => {
                // An outdated minimum RTT makes the target too small to ever reach.
                let overdue = now.saturating_duration_since(self.cycle_stamp) > self.rtt * 4;
                if self.bytes_in_flight <= self.bdp() || overdue {
                    self.enter_probe_bw(now);
                }
            }
            State::ProbeBW(phase) => {
                self.update_probe_bw(phase, now, min_rtt_expired);
            }
            State::ProbeRTT => {
                self.update_probe_rtt(now);
            }
        }
    }

    fn update_probe_bw(&mut self, phase: ProbeBwPhase, now: Instant, min_rtt_expired: bool) {
        let elapsed = now.duration_since(self.cycle_stamp);

        // Check if the minimum-RTT sample has expired.
        if min_rtt_expired || self.expired_min_rtt.is_some() {
            self.enter_probe_rtt();
            return;
        }

        match phase {
            ProbeBwPhase::Up => {
                // Exit UP after one min_rtt or if inflight is above target
                if elapsed > self.model_rtt() || self.bytes_in_flight > self.target_inflight() {
                    self.state = State::ProbeBW(ProbeBwPhase::Down);
                    self.pacing_gain = PROBE_BW_DOWN_GAIN;
                    self.cwnd_gain = DEFAULT_CWND_GAIN;
                    self.cycle_stamp = now;
                }
            }
            ProbeBwPhase::Down => {
                // Exit DOWN once inflight drained below BDP. ACKs that are still on their way
                // can keep it above on a short path, so the phase is bounded as well.
                if elapsed > self.model_rtt() * DOWN_ROUNDS || self.bytes_in_flight <= self.bdp() {
                    self.state = State::ProbeBW(ProbeBwPhase::Cruise);
                    self.pacing_gain = PROBE_BW_CRUISE_GAIN;
                    self.cwnd_gain = DEFAULT_CWND_GAIN;
                    self.cycle_stamp = now;
                }
            }
            ProbeBwPhase::Cruise => {
                // Probe again after six cycles of one min_rtt each
                if elapsed > self.model_rtt() {
                    self.cycle_stamp = now;
                    self.cycle_count += 1;
                    if self.cycle_count == 1 {
                        // Until now the answers were about the probe and the drain after it.
                        self.cruise_answers = [0; 2];
                    }
                }
                if self.cycle_count >= 6 {
                    let quiet = self.cycle_use.is_quiet(self.max_bw, now);
                    self.cycle_use = SendUse::new(now);
                    let queued = self.queue_watch.end_cycle(self.model_rtt(), quiet, now);
                    if !queued && !quiet {
                        // The queue emptied by itself and showed the known round trip. That is all
                        // a probe could find out, so none is due.
                        self.min_rtt = self.model_rtt();
                        self.min_rtt_stamp = now;
                    }
                    if self.queue_watch.doubts_min_rtt(self.rtt, now)
                        && self.trusted_until.is_none_or(|until| now >= until)
                    {
                        self.queue_watch = QueueWatch::new(now);
                        self.doubted_min_rtt = Some(self.model_rtt());
                        self.enter_probe_rtt();
                        return;
                    }
                    let [acked, lost] = self.cruise_answers;
                    if acked + lost >= LOSS_SAMPLE_PACKETS * self.mss {
                        self.steady_loss = lost as f64 / (acked + lost) as f64;
                    }
                    self.state = State::ProbeBW(ProbeBwPhase::Up);
                    self.pacing_gain = self.probe_gain();
                    self.cwnd_gain = PROBE_BW_UP_CWND_GAIN;
                    self.cycle_count = 0;
                }
            }
        }
    }

    fn update_probe_rtt(&mut self, now: Instant) {
        // Half a bandwidth-delay product empties the queue and keeps the data flowing.
        let reduced = (self.bdp() / 2).max(self.min_pipe_cwnd());
        self.cwnd = reduced;

        if self.probe_rtt_done_stamp.is_none() && self.bytes_in_flight <= reduced {
            // What is still in the queue needs one round trip before the measurement counts. A
            // doubt only asks about this path, so it need not overlap with other senders.
            let shortest =
                if self.doubted_min_rtt.is_some() { Duration::ZERO } else { PROBE_RTT_DURATION };
            self.probe_rtt_done_stamp = Some(now + shortest.max(self.rtt * 2));
        }

        // A sample near the known minimum proves that the queue is empty and the path the same.
        let known = self.model_rtt();
        let confirmed = self
            .probed_min_rtt
            .is_some_and(|rtt| rtt <= known + (known / 16).max(Duration::from_millis(1)));
        if confirmed && self.probe_rtt_done_stamp.is_none() {
            self.probe_rtt_done_stamp = Some(now);
        }
        if let Some(done) = self.probe_rtt_done_stamp {
            if now >= done || confirmed {
                // Restore cwnd and return to ProbeBW
                self.min_rtt_stamp = now;
                self.min_rtt_expired = false;
                // Taking over a slightly larger sample would let the minimum creep upwards.
                self.min_rtt = match self.probed_min_rtt.take() {
                    Some(probed) if !confirmed => probed,
                    Some(probed) => probed.min(known),
                    None => known,
                };
                self.expired_min_rtt = None;
                self.rate_window = rate_window(self.min_rtt);
                self.cwnd = max(self.prior_cwnd, self.min_pipe_cwnd());
                self.enter_probe_bw(now);
                let doubted = self.doubted_min_rtt.take();
                if doubted.is_some_and(|before| rtt_has_grown(before, self.min_rtt)) {
                    self.restart_startup();
                } else {
                    self.trusted_until = Some(now + self.min_rtt_window);
                }
            }
        }
    }

    /// Look for the bandwidth of a changed path from the current estimate on.
    fn restart_startup(&mut self) {
        // What was lost before says nothing about the new search, and would end it at once.
        self.round_loss = RoundLoss::default();
        self.state = State::Startup;
        self.pacing_gain = STARTUP_PACING_GAIN;
        self.cwnd_gain = STARTUP_CWND_GAIN;
        self.full_bw = 0;
        self.full_bw_count = 0;
        self.full_bw_reached = false;
    }

    // -----------------------------------------------------------------------
    // Control parameter updates
    // -----------------------------------------------------------------------

    fn update_pacing_rate(&mut self) {
        if self.max_bw == 0 {
            return;
        }
        // Conservative BW estimate discounted by loss
        let loss_discount = 1.0 - self.current_loss_rate() * LOSS_BW_DISCOUNT;
        let effective_bw = (self.max_bw as f64 * loss_discount).max(0.0);
        let model_rate = (effective_bw * self.pacing_gain).max(0.0) as u64;
        self.pacing_rate = if matches!(self.state, State::Startup) {
            self.startup_pacing_floor.max(model_rate)
        } else {
            model_rate
        };
    }

    fn update_cwnd(&mut self) {
        let target = self.target_inflight();

        // In ProbeRTT, cwnd is managed by update_probe_rtt
        if matches!(self.state, State::ProbeRTT) {
            return;
        }

        // Ack aggregation extra headroom
        self.extra_acked = self.ack_epoch_acked.saturating_sub(self.cwnd);
        let boost = min(self.extra_acked, self.mss * 4);

        self.cwnd = max(target + boost, self.window_floor);
    }

    // -----------------------------------------------------------------------
    // Main ACK processing
    // -----------------------------------------------------------------------

    fn process_ack(&mut self, acked_bytes: usize, now: Instant) {
        // Delivery accounting advances only on ACK samples. The send path has
        // a separate byte counter for round tracking and must not move this
        // clock.
        self.delivered = self.delivered.saturating_add(acked_bytes as u64);
        self.rate_window_acked = self.rate_window_acked.saturating_add(acked_bytes as u64);
        if now.saturating_duration_since(self.delivered_time) >= self.rate_window {
            let delivery_rate = self.compute_delivery_rate(self.rate_window_acked, now);
            // Lost packets lower the rate that arrives and the one that is sent next, so twice.
            let confirmed = self.flights.confirm(delivery_rate, 2.0 * self.current_loss_rate());
            let matters = !self.full_bw_reached || has_any_queue(self.min_rtt, self.rtt);
            let delivery_rate = if matters { confirmed } else { delivery_rate };
            self.delivered_time = now;
            self.rate_window_acked = 0;
            // A slow sample of a quiet application says nothing about the path.
            if delivery_rate >= self.max_bw || !self.sample_use.is_quiet(self.pacing_rate, now) {
                self.update_bandwidth(delivery_rate);
            }
            self.sample_use = SendUse::new(now);
            self.check_full_bw_reached(now);
        }

        if self.window_floor < self.restored_floor {
            let growth = acked_bytes.min(self.sent_since_restart);
            self.sent_since_restart -= growth;
            self.window_floor = (self.window_floor + growth).min(self.restored_floor);
        }

        // Track ack epoch
        self.ack_epoch_acked += acked_bytes;
        self.aggregation.on_acked(acked_bytes, self.max_bw, self.model_rtt(), now);

        // Idle restart detection
        if self.bytes_in_flight == 0 {
            self.idle_restart = true;
        } else if self.idle_restart {
            self.pacing_gain = self.pacing_gain.max(1.0);
            self.idle_restart = false;
        }

        // State machine
        self.update_state_machine(now);

        // Control updates
        self.update_pacing_rate();
        self.update_cwnd();
    }

    fn update_rtt_at(&mut self, rtt: Duration, now: Instant) {
        self.rtt = rtt;
        if matches!(self.state, State::ProbeRTT) {
            self.probed_min_rtt = Some(self.probed_min_rtt.map_or(rtt, |min| min.min(rtt)));
        }
        let age = now.saturating_duration_since(self.min_rtt_stamp);
        // A longer first round trip is no queue. Kept as one, it would halve the window of a far server for ten seconds.
        let is_first = std::mem::take(&mut self.min_rtt_assumed);
        if rtt <= self.model_rtt() || is_first {
            self.min_rtt = rtt;
            self.expired_min_rtt = None;
            self.min_rtt_stamp = now;
            self.min_rtt_expired = false;
        } else if self.expired_min_rtt.is_some() {
            self.min_rtt = self.min_rtt.min(rtt);
        } else if self.min_rtt_expired || age >= self.min_rtt_window {
            self.expired_min_rtt = Some(self.min_rtt);
            self.min_rtt = rtt;
            self.min_rtt_stamp = now;
            self.min_rtt_expired = false;
        }
        self.rate_window = rate_window(self.model_rtt());
        self.queue_watch.record(rtt);
    }
}

// ---------------------------------------------------------------------------
// CongestionController trait implementation
// ---------------------------------------------------------------------------

impl CongestionController for Bbr2 {
    fn seeks_bandwidth(&self) -> bool {
        matches!(self.state, State::Startup)
    }

    fn on_packet_sent(&mut self, pkt_num: u64, sent_bytes: usize, now: Instant) {
        self.flights.on_sent(pkt_num, self.bytes_in_flight == 0, now);
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(sent_bytes);
        self.sent_bytes = self.sent_bytes.saturating_add(sent_bytes as u64);
        self.sent_since_restart = self.sent_since_restart.saturating_add(sent_bytes);

        // Round tracking
        if self.sent_bytes >= self.next_round_sent_bytes {
            self.round_count = self.round_count.saturating_add(1);
            self.round_start = true;
            self.next_round_sent_bytes = self.sent_bytes.saturating_add(self.cwnd as u64);
            self.ack_epoch_acked = 0;
            // Reset per-round loss tracking
            self.round_loss.next_round(self.mss);
        } else {
            self.round_start = false;
        }

        let window_filled = self.bytes_in_flight.saturating_add(self.mss) > self.cwnd;
        self.sample_use.record(sent_bytes, window_filled);
        self.cycle_use.record(sent_bytes, window_filled);
        self.round_use.record(sent_bytes, window_filled);

        // App-limited marking
        if self.bytes_in_flight < self.cwnd / 2 {
            self.app_limited = self.delivered;
        }

        if let Some(ref cb) = self.fec_on_sent {
            cb(pkt_num, sent_bytes);
        }
    }

    fn on_ack(&mut self, acked_bytes: usize, now: Instant) {
        self.on_ack_of(u64::MAX, acked_bytes, now);
    }

    fn on_ack_of(&mut self, newest: u64, acked_bytes: usize, now: Instant) {
        self.flights.on_acked(newest, acked_bytes, self.min_rtt, self.mss, now);
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(acked_bytes);

        // Process BBR2 model BEFORE updating delivery timestamp so that
        // compute_delivery_rate() sees the previous delivered_time and correctly
        // computes elapsed = now - prev_delivered_time > 0.
        self.process_ack(acked_bytes, now);

        self.cruise_answers[0] += acked_bytes;

        // EWMA loss tracking
        let decay = 1.0 - LOSS_ALPHA;
        self.loss_acked = self.loss_acked * decay + acked_bytes as f32;
        self.loss_lost *= decay;
        self.round_loss.acked += acked_bytes;
    }

    fn on_loss(&mut self, lost_bytes: usize, now: Instant) {
        self.on_loss_packet(0, lost_bytes, now);
    }

    fn on_loss_packet(&mut self, packet_num: u64, lost_bytes: usize, _now: Instant) {
        self.flights.on_lost(lost_bytes);
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);

        if let Some(ref cb) = self.fec_on_lost {
            cb(packet_num, lost_bytes);
        }

        // EWMA loss tracking
        let decay = 1.0 - LOSS_ALPHA;
        self.loss_acked *= decay;
        self.loss_lost = self.loss_lost * decay + lost_bytes as f32;

        self.cruise_answers[1] += lost_bytes;

        // Per-round loss
        self.round_loss.lost += lost_bytes;

        // BBR2 loss response: reduce cwnd by lost_bytes (but not below min)
        if !matches!(self.state, State::Startup) {
            self.cwnd = max(self.cwnd.saturating_sub(lost_bytes), self.min_pipe_cwnd());
        }
    }

    fn update_rtt(&mut self, rtt: Duration) {
        // Compatibility callers do not provide a sample timestamp. Preserve
        // the duration and the non-expiry part of min-RTT tracking without
        // introducing an ambient clock read.
        Bbr2::update_rtt_at(self, rtt, self.min_rtt_stamp);
    }

    fn update_rtt_at(&mut self, rtt: Duration, now: Instant) {
        Bbr2::update_rtt_at(self, rtt, now);
    }

    fn assume_rtt(&mut self, rtt: Duration, now: Instant) {
        self.update_rtt_at(rtt, now);
        self.min_rtt_assumed = true;
    }

    fn update_rtt_var(&mut self, rtt_var: Duration) {
        self.rtt_var = rtt_var;
    }

    fn discard_in_flight(&mut self, bytes: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
    }

    fn on_persistent_congestion(&mut self, min_cwnd: usize) {
        // Restart the bandwidth model (RFC 9002 sec. 7.6 allows a full reset).
        self.restart_startup();
        self.max_bw = 0;
        self.max_bw_filter = MaxBwFilter::new();
        self.cwnd = min_cwnd.max(self.mss * 2);
        self.window_floor = self.min_pipe_cwnd();
        self.ack_epoch_acked = 0;
        self.extra_acked = 0;
        self.aggregation.reset();
        self.sent_since_restart = 0;
        self.startup_pacing_floor =
            Self::startup_pacing_rate(self.cwnd, self.rtt, self.pacing_gain);
        self.pacing_rate = self.startup_pacing_floor;
        // The path may have changed meanwhile, so its next round trip counts as the shortest one (RFC 9002, section 5.2).
        self.expired_min_rtt = None;
        self.min_rtt_assumed = true;
    }

    fn on_path_change(&mut self, event: PathChangeEvent) {
        self.cwnd = event.congestion_window.max(self.mss * 2);
        self.ack_epoch_acked = 0;
        self.extra_acked = 0;
        self.aggregation.reset();
        self.idle_restart = false;
        self.probe_rtt_done_stamp = None;
        self.prior_cwnd = event.probe_target.max(self.cwnd);

        if event.kind == PathChangeKind::NewAddress {
            self.state = State::Startup;
            self.pacing_gain = STARTUP_PACING_GAIN;
            self.cwnd_gain = STARTUP_CWND_GAIN;
            self.max_bw_filter = MaxBwFilter::new();
            self.max_bw = 0;
            self.min_rtt = event.validation_rtt;
            self.min_rtt_assumed = true;
            self.expired_min_rtt = None;
            self.probed_min_rtt = None;
            self.trusted_until = None;
            self.rtt = event.validation_rtt;
            self.rtt_var = event.validation_rtt / 2;
            self.min_rtt_stamp = event.now;
            self.min_rtt_expired = false;
            self.loss_acked = 0.0;
            self.loss_lost = 0.0;
            self.round_loss = RoundLoss::default();
            self.delivered = 0;
            self.delivered_time = event.now;
            self.rate_window_acked = 0;
            self.flights = FlightLimit::new(event.now);
            self.app_limited = 0;
            self.sent_bytes = 0;
            self.next_round_sent_bytes = 0;
            self.round_count = 0;
            self.full_bw_check_at = 0;
            self.round_start = false;
            self.full_bw_reached = false;
            self.full_bw_count = 0;
            self.full_bw = 0;
            self.cycle_count = 0;
            self.cruise_answers = [0; 2];
            self.steady_loss = 0.0;
            self.cycle_stamp = event.now;
            self.startup_pacing_floor =
                Self::startup_pacing_rate(self.cwnd, self.rtt, STARTUP_PACING_GAIN);
            self.pacing_rate = self.startup_pacing_floor;
        }
    }

    fn cwnd(&self) -> usize {
        self.cwnd
    }

    fn set_cwnd(&mut self, cwnd: usize) {
        self.cwnd = cwnd.max(self.mss * 2);
    }

    fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight
    }

    fn pacing_rate(&self) -> Option<u64> {
        if self.pacing_rate > 0 {
            Some(self.pacing_rate)
        } else {
            None
        }
    }

    fn loss_rate(&self) -> f32 {
        let total = self.loss_acked + self.loss_lost;
        if total <= f32::EPSILON {
            0.0
        } else {
            (self.loss_lost / total).clamp(0.0, 1.0)
        }
    }

    fn mss(&self) -> usize {
        self.mss
    }

    fn send_quantum(&self) -> usize {
        super::paced_burst(self.cwnd, self.mss, self.pacing_rate, super::PACED_BURST_MAX)
    }

    fn can_send(&self, sz: usize) -> bool {
        self.bytes_in_flight.saturating_add(sz) <= self.cwnd
    }

    fn set_fec_callbacks(
        &mut self,
        on_sent: Arc<dyn Fn(u64, usize) + Send + Sync>,
        on_lost: Arc<dyn Fn(u64, usize) + Send + Sync>,
    ) {
        self.fec_on_sent = Some(on_sent);
        self.fec_on_lost = Some(on_lost);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_in_startup() {
        let bbr = Bbr2::new(12_000, 1200);
        assert_eq!(bbr.state, State::Startup);
        assert_eq!(bbr.pacing_gain, STARTUP_PACING_GAIN);
        assert_eq!(bbr.cwnd_gain, STARTUP_CWND_GAIN);
        assert_eq!(
            bbr.pacing_rate(),
            Some(Bbr2::startup_pacing_rate(12_000, INITIAL_RTT, STARTUP_PACING_GAIN))
        );
    }

    #[test]
    fn slow_first_ack_does_not_collapse_startup_pacing() {
        let mut bbr = Bbr2::new(12_000, 1200);
        let initial_rate = bbr.pacing_rate().expect("startup pacing must be initialized");
        let now = Instant::now();

        bbr.on_packet_sent(1, 1200, now);
        bbr.on_ack(1200, now + Duration::from_secs(10));
        bbr.set_pacing_rate(1);
        bbr.on_packet_sent(2, 1200, now + Duration::from_secs(10));
        bbr.on_ack(1200, now + Duration::from_secs(20));

        assert_eq!(bbr.state, State::Startup);
        assert!(
            bbr.pacing_rate().is_some_and(|rate| rate >= initial_rate),
            "a transient slow first delivery sample must not schedule a multi-second startup stall"
        );
    }

    #[test]
    fn cwnd_positive_after_ack() {
        let mut bbr = Bbr2::new(12_000, 1200);
        let now = Instant::now();
        bbr.on_packet_sent(1, 1200, now);
        bbr.on_ack(1200, now);
        assert!(bbr.cwnd() >= bbr.min_pipe_cwnd());
    }

    #[test]
    fn loss_does_not_panic() {
        let mut bbr = Bbr2::new(12_000, 1200);
        let now = Instant::now();
        bbr.on_packet_sent(1, 1200, now);
        bbr.on_loss(1200, now);
        assert!(bbr.cwnd() > 0);
    }

    #[test]
    fn pacing_rate_non_zero_after_acks() {
        let mut bbr = Bbr2::new(12_000, 1200);
        let now = Instant::now();
        // Send 10 packets at 10ms intervals and ACK after the final send.
        // The ACK clock remains independent from the send timestamps.
        for i in 0..10_u64 {
            bbr.on_packet_sent(i, 1200, now + Duration::from_millis(i * 10));
        }
        bbr.on_ack(6000, now + Duration::from_millis(100));
        assert!(
            bbr.pacing_rate().unwrap_or(0) > 0,
            "pacing_rate must be > 0 after ACKs with time delta"
        );
        assert!(bbr.cwnd() >= bbr.min_pipe_cwnd());
    }

    #[test]
    fn min_pipe_cwnd_floor() {
        let bbr = Bbr2::new(12_000, 1200);
        assert_eq!(bbr.min_pipe_cwnd(), 4 * 1200);
    }

    #[test]
    fn loss_rate_tracking() {
        let mut bbr = Bbr2::new(12_000, 1200);
        let now = Instant::now();
        bbr.on_packet_sent(1, 6000, now);
        bbr.on_ack(3000, now);
        bbr.on_loss(3000, now);
        let lr = bbr.loss_rate();
        assert!(lr > 0.0);
        assert!(lr <= 1.0);
    }

    #[test]
    fn probe_bw_phases_exist() {
        // Verify the state enum compiles with all sub-phases
        let _up = State::ProbeBW(ProbeBwPhase::Up);
        let _down = State::ProbeBW(ProbeBwPhase::Down);
        let _cruise = State::ProbeBW(ProbeBwPhase::Cruise);
    }

    #[test]
    fn fec_callbacks_work() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let mut bbr = Bbr2::new(12_000, 1200);
        let sent_pkt = Arc::new(AtomicU64::new(0));
        let lost_pkt = Arc::new(AtomicU64::new(u64::MAX));
        let sp = Arc::clone(&sent_pkt);
        let lp = Arc::clone(&lost_pkt);
        bbr.set_fec_callbacks(
            Arc::new(move |pn, _| {
                sp.store(pn, Ordering::Relaxed);
            }),
            Arc::new(move |pn, _| {
                lp.store(pn, Ordering::Relaxed);
            }),
        );
        let now = Instant::now();
        bbr.on_packet_sent(42, 1200, now);
        assert_eq!(sent_pkt.load(Ordering::Relaxed), 42);
        bbr.on_loss_packet(99, 1200, now);
        assert_eq!(lost_pkt.load(Ordering::Relaxed), 99);
    }

    #[test]
    fn bdp_calculation() {
        let mut bbr = Bbr2::new(12_000, 1200);
        bbr.max_bw = 1_000_000; // 1 MB/s
        bbr.min_rtt = Duration::from_millis(50); // 50ms
                                                 // BDP = 1_000_000 * 0.05 = 50_000
        assert_eq!(bbr.bdp(), 50_000);
    }

    #[test]
    fn max_bw_updates_after_delivery_rate() {
        // max_bw must be > 0 after ACKs with real time gaps.
        // Regression guard for the delivered_time ordering fix.
        let mut bbr = Bbr2::new(50_000, 1200);
        let t0 = Instant::now();
        let rtt = Duration::from_millis(20);
        for i in 0..5_u64 {
            bbr.on_packet_sent(i, 12_000, t0 + rtt * i as u32);
            bbr.on_ack(12_000, t0 + rtt * i as u32 + rtt);
        }
        assert!(bbr.max_bw > 0, "max_bw must be non-zero after ACKs with time delta");
    }

    #[test]
    fn send_events_do_not_count_as_delivered_or_reset_delivery_clock() {
        let mut bbr = Bbr2::new(50_000, 1200);
        let delivered_before = bbr.delivered;
        let delivery_clock_before = bbr.delivered_time;

        bbr.on_packet_sent(1, 12_000, delivery_clock_before + Duration::from_millis(100));

        assert_eq!(bbr.delivered, delivered_before);
        assert_eq!(bbr.delivered_time, delivery_clock_before);
    }

    #[test]
    fn delivery_rate_uses_ack_clock_not_send_clock() {
        let mut bbr = Bbr2::new(50_000, 1200);
        let start = bbr.delivered_time;
        bbr.on_packet_sent(1, 1200, start + Duration::from_millis(100));
        bbr.on_ack(1200, start + Duration::from_millis(101));

        assert_eq!(bbr.delivered_time, start + Duration::from_millis(101));
        assert!(
            (11_800..=12_000).contains(&bbr.max_bw),
            "delivery rate must use the 101 ms ACK interval, got {}",
            bbr.max_bw
        );
    }

    #[test]
    fn bytes_in_flight_tracks_send_and_ack() {
        let mut bbr = Bbr2::new(50_000, 1200);
        let now = Instant::now();
        assert_eq!(bbr.bytes_in_flight(), 0);
        bbr.on_packet_sent(1, 3600, now);
        assert_eq!(bbr.bytes_in_flight(), 3600);
        bbr.on_ack(1200, now + Duration::from_millis(20));
        assert_eq!(bbr.bytes_in_flight(), 2400);
    }

    #[test]
    fn bytes_in_flight_send_saturates_at_usize_max() {
        let mut bbr = Bbr2::new(12_000, 1200);
        bbr.bytes_in_flight = usize::MAX - 10;
        bbr.on_packet_sent(1, 20, Instant::now());
        assert_eq!(bbr.bytes_in_flight(), usize::MAX);
    }

    #[test]
    fn min_rtt_window_replaces_stale_sample() {
        let mut bbr = Bbr2::new(12_000, 1200);
        bbr.min_rtt_window = Duration::from_millis(10);
        let initial_stamp = bbr.min_rtt_stamp;
        bbr.update_rtt_at(Duration::from_millis(20), initial_stamp + Duration::from_millis(1));
        let sample_stamp = bbr.min_rtt_stamp;

        bbr.update_rtt_at(Duration::from_millis(50), sample_stamp + Duration::from_millis(11));

        assert_eq!(bbr.min_rtt, Duration::from_millis(50));
        assert!(!bbr.min_rtt_expired);
        assert_eq!(bbr.min_rtt_stamp, sample_stamp + Duration::from_millis(11));
    }

    #[test]
    fn set_cwnd_preserves_min_rtt_sample() {
        let mut bbr = Bbr2::new(12_000, 1200);
        bbr.min_rtt = Duration::from_millis(25);
        bbr.set_cwnd(24_000);
        assert_eq!(bbr.min_rtt, Duration::from_millis(25));
    }

    #[test]
    fn state_exits_startup_after_bandwidth_plateau() {
        // BBR2 must leave Startup once full_bw_reached (3 rounds without 25% BW growth).
        let mut bbr = Bbr2::new(50_000, 1200);
        let t0 = Instant::now();
        let rtt = Duration::from_millis(20);
        for i in 0..10_u64 {
            bbr.on_packet_sent(i, 12_000, t0 + rtt * i as u32);
            bbr.on_ack(12_000, t0 + rtt * i as u32 + rtt);
        }
        assert!(
            !matches!(bbr.state, State::Startup),
            "BBR2 must exit Startup after bandwidth plateau"
        );
    }

    #[test]
    fn can_send_respects_cwnd() {
        let mut bbr = Bbr2::new(12_000, 1200);
        let now = Instant::now();
        // Fill the window
        bbr.on_packet_sent(1, 12_000, now);
        assert!(!bbr.can_send(1), "must not send when cwnd is full");
        bbr.on_ack(12_000, now + Duration::from_millis(20));
        assert!(bbr.can_send(1200), "must allow send after window clears");
    }

    #[test]
    fn send_quantum_capped_at_3mss() {
        let bbr = Bbr2::new(100_000, 1200);
        assert_eq!(bbr.send_quantum(), 3 * 1200);
    }
}
