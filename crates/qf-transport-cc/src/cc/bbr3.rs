//! BBR v3 congestion control - QuicFuscate variant.
//!
//! Four-state machine (Startup/Drain/ProbeBw/ProbeRtt) with delivery-rate-based
//! bandwidth estimation and pacing.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    configured_min_rtt_window_with_snapshot, delivery_rate::FlightLimit, has_any_queue,
    rate_window, rtt_has_grown, AckAggregation, CongestionController, PathChangeEvent,
    PathChangeKind, QueueWatch, RoundLoss, SendUse, ACK_ROOM_PACKETS, LOSS_SAMPLE_PACKETS,
    MIN_RATE_WINDOW, UNDENIABLE_QUEUE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const BW_PROBE_UP_ROUNDS: u64 = 3;
const INITIAL_RTT: Duration = Duration::from_millis(100);
const STARTUP_PACING_GAIN: f64 = 2.77;

/// Default pacing gain cycle (standard BBR3 - no stealth shaping).
const PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

/// Loss that ends Startup if the queue has grown as well, as in the BBR draft. A radio link loses as much without a queue.
const OVERFLOW_LOSS: f64 = 0.02;

/// What one gain cycle saw of the path, and the bandwidth of the cycle before.
///
/// Fewer delivered bytes alone do not prove a slower path: the application may be quiet, or a
/// radio link may lose packets at random. Only a queue that never empties, or the loss of more
/// than half of all packets, lets the older bandwidth expire.
#[derive(Debug, Clone, Copy, Default)]
struct PathCycle {
    bandwidth: u64,
    previous_bandwidth: u64,
    acked: usize,
    lost: usize,
}

impl PathCycle {
    fn is_flooded(&self, mss: usize) -> bool {
        self.lost > self.acked && self.acked + self.lost >= LOSS_SAMPLE_PACKETS * mss
    }

    fn loss(&self) -> f64 {
        self.lost as f64 / (self.acked + self.lost).max(1) as f64
    }

    /// Start the next cycle and return the bandwidth that still holds.
    fn finish(&mut self, estimate: u64, queued: bool, mss: usize) -> u64 {
        let congested = (queued || self.is_flooded(mss)) && self.bandwidth > 0;
        let holds = if congested { self.bandwidth.max(self.previous_bandwidth) } else { estimate };
        *self = Self {
            previous_bandwidth: if congested { self.bandwidth } else { estimate },
            ..Self::default()
        };
        holds.min(estimate)
    }
}

/// BBR v3 congestion controller.
pub struct Bbr3 {
    state: State,
    cwnd: usize,
    min_cwnd: usize,
    /// Floor that the window regains by slow start after persistent congestion.
    restored_min_cwnd: usize,
    /// Bytes sent since that restart whose ACK may still raise the floor.
    sent_since_restart: usize,
    mss: usize,
    bytes_in_flight: usize,
    pacing_rate: u64,
    startup_pacing_floor: u64,
    pacing_gain: f64,
    cwnd_gain: f64,
    btlbw: u64,
    path_cycle: PathCycle,
    /// Share of packets lost in the last gain cycle.
    cycle_loss: f64,
    cycle_use: SendUse,
    /// Since the last round of Startup.
    round_use: SendUse,
    round_loss: RoundLoss,
    queue_watch: QueueWatch,
    /// Minimum RTT that a queue of several cycles called into question.
    doubted_min_rtt: Option<Duration>,
    /// A measurement that confirmed the minimum RTT answers all doubts until then.
    trusted_until: Option<Instant>,
    min_rtt: Duration,
    /// No round trip was measured yet, so the minimum is only assumed.
    min_rtt_assumed: bool,
    rtt: Duration,
    /// EWMA RTT variance propagated from recovery (RFC 6298 `rttvar`).
    rtt_var: Duration,
    min_rtt_window: Duration,
    min_rtt_expired: bool,
    /// Expired minimum RTT. The model keeps it until PROBE_RTT has emptied the queue: the sample
    /// that replaces it could contain a standing queue, and a model built on that would keep the
    /// queue and let it grow with every window.
    expired_min_rtt: Option<Duration>,
    /// Smallest RTT while the window is reduced to measure it.
    probed_min_rtt: Option<Duration>,
    // Loss tracking
    loss_acked: f32,
    loss_lost: f32,
    loss_alpha: f32,
    // State machine fields
    probe_rtt_done_stamp: Option<Instant>,
    probe_rtt_round_done: bool,
    packet_conservation: bool,
    prior_cwnd: usize,
    full_bw_reached: bool,
    full_bw: u64,
    full_bw_count: u32,
    cycle_index: usize,
    cycle_stamp: Instant,
    ack_epoch_acked: usize,
    extra_acked: usize,
    aggregation: AckAggregation,
    epoch_start: bool,
    idle_restart: bool,
    probe_rtt_min_stamp: Instant,
    delivered: u64,
    delivered_time: Instant,
    /// Bytes acked since the `delivered_time` anchor; the delivery-rate sample
    /// is taken over a whole window, never per ACK frame.
    rate_window_acked: u64,
    rate_window: Duration,
    flights: FlightLimit,
    app_limited: u64,
    round_count: u64,
    round_start: bool,
    next_round_delivered: u64,
    // FEC callbacks
    fec_on_sent: Option<Arc<dyn Fn(u64, usize) + Send + Sync>>,
    fec_on_lost: Option<Arc<dyn Fn(u64, usize) + Send + Sync>>,
}

impl Bbr3 {
    fn startup_pacing_rate(cwnd: usize, rtt: Duration, pacing_gain: f64) -> u64 {
        let rtt_seconds = rtt.max(Duration::from_millis(1)).as_secs_f64();
        ((cwnd as f64 / rtt_seconds) * pacing_gain).clamp(1.0, u64::MAX as f64) as u64
    }

    /// Create a new BBR3 controller with the given initial window and MSS.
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
        let min_cwnd = initial_cwnd.max(mss * 4);
        let startup_pacing_floor =
            Self::startup_pacing_rate(min_cwnd, INITIAL_RTT, STARTUP_PACING_GAIN);
        Self {
            state: State::Startup,
            cwnd: min_cwnd,
            min_cwnd,
            restored_min_cwnd: min_cwnd,
            sent_since_restart: 0,
            mss,
            bytes_in_flight: 0,
            pacing_rate: startup_pacing_floor,
            startup_pacing_floor,
            pacing_gain: STARTUP_PACING_GAIN,
            cwnd_gain: 2.0,
            btlbw: 0,
            path_cycle: PathCycle::default(),
            cycle_loss: 0.0,
            cycle_use: SendUse::new(now),
            round_use: SendUse::new(now),
            round_loss: RoundLoss::default(),
            queue_watch: QueueWatch::new(now),
            doubted_min_rtt: None,
            trusted_until: None,
            min_rtt: INITIAL_RTT,
            min_rtt_assumed: true,
            rtt: INITIAL_RTT,
            rtt_var: Duration::ZERO,
            min_rtt_window: configured_min_rtt_window_with_snapshot(environment),
            min_rtt_expired: false,
            expired_min_rtt: None,
            probed_min_rtt: None,
            loss_acked: 0.0,
            loss_lost: 0.0,
            loss_alpha: 0.1,
            probe_rtt_done_stamp: None,
            probe_rtt_round_done: false,
            packet_conservation: false,
            prior_cwnd: 0,
            full_bw_reached: false,
            full_bw: 0,
            full_bw_count: 0,
            cycle_index: 0,
            cycle_stamp: now,
            ack_epoch_acked: 0,
            extra_acked: 0,
            aggregation: AckAggregation::new(now),
            epoch_start: false,
            idle_restart: false,
            probe_rtt_min_stamp: now,
            delivered: 0,
            delivered_time: now,
            rate_window_acked: 0,
            rate_window: MIN_RATE_WINDOW,
            flights: FlightLimit::new(now),
            app_limited: 0,
            round_count: 0,
            round_start: false,
            next_round_delivered: 0,
            fec_on_sent: None,
            fec_on_lost: None,
        }
    }

    /// Minimum RTT that the model builds on.
    fn model_rtt(&self) -> Duration {
        self.expired_min_rtt.unwrap_or(self.min_rtt)
    }

    /// Mark the minimum-RTT sample stale without exposing an unbounded BDP.
    fn refresh_min_rtt_window(&mut self, now: Instant) -> bool {
        if self.min_rtt_expired {
            return true;
        }
        if now.saturating_duration_since(self.probe_rtt_min_stamp) < self.min_rtt_window {
            return false;
        }
        self.min_rtt_expired = true;
        true
    }

    #[cfg(test)]
    fn set_pacing_rate(&mut self, rate: u64) {
        self.pacing_rate = rate;
    }

    /// Run the BBR3 state machine on ACK.
    fn bbr3_on_ack(&mut self, acked_bytes: usize, now: Instant) {
        // `delivered_time` anchors an ACK-clocked measurement window, not a
        // per-ACK sample. Sampling each ACK frame against the time since the
        // previous frame pins the estimate at `frame_bytes / 1ms` whenever ACKs
        // arrive faster than 1kHz: the 1ms elapsed floor then becomes the hard
        // throughput ceiling and pacing locks into that fixed point. Bytes are
        // accumulated across frames until the window spans at least
        // the rate window, so the sample always reflects a real interval.
        self.rate_window_acked = self.rate_window_acked.saturating_add(acked_bytes as u64);
        let window_elapsed = now.saturating_duration_since(self.delivered_time);
        let delivery_rate = if window_elapsed >= self.rate_window {
            let rate =
                (self.rate_window_acked as f64 / window_elapsed.as_secs_f64()).max(0.0) as u64;
            let confirmed = self.flights.confirm(rate, 0.0);
            let matters = !self.full_bw_reached || has_any_queue(self.min_rtt, self.rtt);
            let rate = if matters { confirmed } else { rate };
            self.rate_window_acked = 0;
            self.delivered_time = now;
            self.path_cycle.bandwidth = self.path_cycle.bandwidth.max(rate);
            rate
        } else {
            self.btlbw
        };

        // Update delivery tracking AFTER rate computation
        self.delivered += acked_bytes as u64;
        self.round_start = self.delivered >= self.next_round_delivered;
        if self.round_start {
            self.round_count = self.round_count.saturating_add(1);
            self.next_round_delivered = self.delivered.saturating_add(self.cwnd as u64);
            self.epoch_start = true;
            self.ack_epoch_acked = 0;
        }
        self.ack_epoch_acked += acked_bytes;
        self.aggregation.on_acked(acked_bytes, self.btlbw, self.model_rtt(), now);

        if delivery_rate > self.btlbw {
            self.btlbw = delivery_rate;
        }
        if self.round_start && !self.full_bw_reached {
            let quiet = self.round_use.is_quiet(self.pacing_rate, now);
            self.round_use = SendUse::new(now);
            let overflows = self.round_loss.overflows(self.mss);
            let loses = self.round_loss.exceeds(OVERFLOW_LOSS);
            self.round_loss.next_round(self.mss);
            if overflows || loses && self.rtt > self.min_rtt + UNDENIABLE_QUEUE {
                // The queue is full and overflows. More rounds would only lose more.
                self.full_bw_reached = true;
            } else if quiet {
                // Such a round measures the application. Leaving Startup on it would freeze the
                // rate at that trickle.
            } else if self.full_bw == 0
                || (self.btlbw as f64) >= (self.full_bw as f64) * STARTUP_GROWTH_TARGET
            {
                self.full_bw = self.btlbw;
                self.full_bw_count = 0;
            } else {
                self.full_bw_count = self.full_bw_count.saturating_add(1);
                if self.full_bw_count >= BW_PROBE_UP_ROUNDS as u32 {
                    self.full_bw_reached = true;
                }
            }
        }

        // State machine transitions
        let min_rtt_expired = self.refresh_min_rtt_window(now);
        match self.state {
            State::Startup => {
                if self.full_bw_reached {
                    self.state = State::Drain;
                    self.pacing_gain = 0.35;
                    self.cwnd_gain = 2.0;
                    self.packet_conservation = true;
                    self.cycle_stamp = now;
                }
            }
            State::Drain => {
                let bdp = (self.btlbw as f64 * self.model_rtt().as_secs_f64()) as usize;
                // An outdated minimum RTT makes the target too small to ever reach.
                let overdue = now.saturating_duration_since(self.cycle_stamp) > self.rtt * 4;
                if self.bytes_in_flight <= bdp || overdue {
                    self.state = State::ProbeBw;
                    self.cycle_index = 0;
                    self.cycle_stamp = now;
                    self.cycle_use = SendUse::new(now);
                    self.path_cycle =
                        PathCycle { previous_bandwidth: self.btlbw, ..PathCycle::default() };
                    self.pacing_gain = PROBE_BW_GAINS[0];
                    self.cwnd_gain = 2.0;
                    self.packet_conservation = false;
                }
            }
            State::ProbeBw => {
                if now.duration_since(self.cycle_stamp) > self.model_rtt()
                    && !self.has_queue_to_drain(now)
                {
                    let next = (self.cycle_index + 1) % 8;
                    self.cycle_index = next;
                    if next == 0 {
                        self.end_path_cycle(now);
                    }
                    self.pacing_gain = self.phase_gain(next);
                    self.cycle_stamp = now;
                }
                if self.queue_watch.doubts_min_rtt(self.rtt, now)
                    && self.trusted_until.is_none_or(|until| now >= until)
                {
                    self.doubted_min_rtt = Some(self.model_rtt());
                    self.queue_watch = QueueWatch::new(now);
                    self.enter_probe_rtt(now);
                }
                // PROBE_RTT shrinks the window to re-measure min_rtt. While the RTT varies a lot it
                // would yield no usable sample, so it waits for a calmer moment, but not for ever:
                // clumped ACKs alone keep the variance high.
                else if min_rtt_expired || self.expired_min_rtt.is_some() {
                    let waited = now.saturating_duration_since(self.probe_rtt_min_stamp);
                    if self.rtt_var <= self.model_rtt() / 8 || waited > self.min_rtt_window / 2 {
                        self.enter_probe_rtt(now);
                    }
                }
            }
            State::ProbeRtt => {
                // A sample near the known minimum proves that the queue is empty and the path the
                // same. Waiting longer would only cost bandwidth.
                let known = self.model_rtt();
                let confirmed = self
                    .probed_min_rtt
                    .is_some_and(|rtt| rtt <= known + (known / 16).max(Duration::from_millis(1)));
                if let Some(done) = self.probe_rtt_done_stamp {
                    if now >= done || confirmed {
                        self.state = State::ProbeBw;
                        self.cwnd = self.prior_cwnd;
                        self.probe_rtt_min_stamp = now;
                        self.min_rtt_expired = false;
                        // Taking over a slightly larger sample would let the minimum creep upwards.
                        self.min_rtt = match self.probed_min_rtt.take() {
                            Some(probed) if !confirmed => probed,
                            Some(probed) => probed.min(known),
                            None => known,
                        };
                        self.expired_min_rtt = None;
                        self.rate_window = rate_window(self.min_rtt);
                        self.probe_rtt_round_done = true;
                        let doubted = self.doubted_min_rtt.take();
                        if doubted.is_some_and(|before| rtt_has_grown(before, self.min_rtt)) {
                            self.restart_startup();
                        } else {
                            self.trusted_until = Some(now + self.min_rtt_window);
                        }
                    }
                }
            }
        }

        // A window below the receiver's packets per ACK waits for its delay timer every round, so
        // the model would confirm its own slowness forever.
        if self.min_cwnd < self.restored_min_cwnd {
            let growth = acked_bytes.min(self.sent_since_restart);
            self.sent_since_restart -= growth;
            self.min_cwnd = (self.min_cwnd + growth).min(self.restored_min_cwnd);
        }

        // Update cwnd
        self.extra_acked = self.ack_epoch_acked.saturating_sub(self.cwnd);
        let burst_boost = ((self.extra_acked / self.mss).min(4)) * self.mss;
        let bdp = self.btlbw as f64 * self.model_rtt().as_secs_f64();
        let mut target_cwnd =
            self.aggregation.widen((self.cwnd_gain * bdp) as usize, bdp as usize, self.mss)
                + burst_boost;
        // After persistent congestion the window first has to grow back.
        if self.min_cwnd >= self.restored_min_cwnd {
            target_cwnd += ACK_ROOM_PACKETS * self.mss;
        }
        if self.epoch_start {
            target_cwnd = target_cwnd.saturating_add(self.mss);
            self.epoch_start = false;
        }
        self.cwnd = if matches!(self.state, State::ProbeRtt) {
            // Half a bandwidth-delay product empties the queue and keeps the data flowing.
            let bdp = (self.btlbw as f64 * self.model_rtt().as_secs_f64()) as usize;
            (bdp / 2).max(self.mss * 4)
        } else {
            target_cwnd.max(self.min_cwnd)
        };

        // Update pacing rate
        if self.bytes_in_flight == 0 {
            self.idle_restart = true;
        } else if self.idle_restart {
            self.pacing_gain = self.pacing_gain.max(1.0);
            self.idle_restart = false;
        }
        let model_rate = (self.pacing_gain * self.btlbw as f64).max(0.0) as u64;
        self.pacing_rate = if matches!(self.state, State::Startup) {
            self.startup_pacing_floor.max(model_rate)
        } else {
            model_rate
        };
    }

    /// Pacing gain of a phase. Lost packets would hide the bandwidth that a probe finds, so the
    /// probe sends them on top, and the next phase drains what that adds.
    fn phase_gain(&self, phase: usize) -> f64 {
        let probe = PROBE_BW_GAINS[0] / (1.0 - self.cycle_loss.min(0.5));
        match phase {
            0 => probe,
            1 => (2.0 - probe).clamp(0.25, PROBE_BW_GAINS[1]),
            _ => PROBE_BW_GAINS[phase],
        }
    }

    /// Whether the draining phase has to go on. Ending it after a fixed time left a part of every
    /// probe in the queue, until the window was full of it.
    fn has_queue_to_drain(&self, now: Instant) -> bool {
        let bdp = (self.btlbw as f64 * self.model_rtt().as_secs_f64()) as usize;
        self.cycle_index == 1
            && self.bytes_in_flight > bdp + ACK_ROOM_PACKETS * self.mss
            && now.duration_since(self.cycle_stamp) < self.model_rtt() * 8
    }

    fn end_path_cycle(&mut self, now: Instant) {
        self.cycle_loss = self.path_cycle.loss();
        let quiet = self.cycle_use.is_quiet(self.btlbw, now);
        self.cycle_use = SendUse::new(now);
        let queued = self.queue_watch.end_cycle(self.model_rtt(), quiet, now);
        if !queued && !quiet {
            // The queue emptied by itself and showed the known round trip. That is all a probe
            // could find out, so none is due.
            self.min_rtt = self.model_rtt();
            self.expired_min_rtt = None;
            self.min_rtt_expired = false;
            self.probe_rtt_min_stamp = now;
        }
        self.btlbw = self.path_cycle.finish(self.btlbw, queued, self.mss);
    }

    fn enter_probe_rtt(&mut self, now: Instant) {
        self.state = State::ProbeRtt;
        self.probed_min_rtt = None;
        self.prior_cwnd = self.cwnd;
        // What is still in the queue needs one round trip before the measurement counts. A regular
        // probe lasts long enough to overlap with those of other senders. A doubt only asks about
        // this path.
        let shortest =
            if self.doubted_min_rtt.is_some() { Duration::ZERO } else { PROBE_RTT_DURATION };
        self.probe_rtt_done_stamp = Some(now + shortest.max(self.rtt * 2));
    }

    /// Look for the bandwidth of a changed path from the current estimate on.
    fn restart_startup(&mut self) {
        // What was lost before says nothing about the new search, and would end it at once.
        self.round_loss = RoundLoss::default();
        self.state = State::Startup;
        self.pacing_gain = STARTUP_PACING_GAIN;
        self.cwnd_gain = 2.0;
        self.full_bw = 0;
        self.full_bw_count = 0;
        self.full_bw_reached = false;
    }

    fn update_rtt_at(&mut self, rtt: Duration, now: Instant) {
        self.rtt = rtt;
        self.queue_watch.record(rtt);
        if matches!(self.state, State::ProbeRtt) {
            self.probed_min_rtt = Some(self.probed_min_rtt.map_or(rtt, |min| min.min(rtt)));
        }
        let age = now.saturating_duration_since(self.probe_rtt_min_stamp);
        // A longer first round trip is no queue. Kept as one, it would halve the window of a far server for ten seconds.
        let is_first = std::mem::take(&mut self.min_rtt_assumed);
        if rtt <= self.model_rtt() || is_first {
            self.min_rtt = rtt;
            self.expired_min_rtt = None;
            self.probe_rtt_min_stamp = now;
            self.min_rtt_expired = false;
        } else if self.expired_min_rtt.is_some() {
            self.min_rtt = self.min_rtt.min(rtt);
        } else if self.min_rtt_expired || age >= self.min_rtt_window {
            self.expired_min_rtt = Some(self.min_rtt);
            self.min_rtt = rtt;
            self.probe_rtt_min_stamp = now;
            self.min_rtt_expired = false;
        }
        self.rate_window = rate_window(self.model_rtt());
    }
}

impl CongestionController for Bbr3 {
    fn seeks_bandwidth(&self) -> bool {
        matches!(self.state, State::Startup)
    }

    fn on_packet_sent(&mut self, pkt_num: u64, sent_bytes: usize, now: Instant) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(sent_bytes);

        let window_filled = self.bytes_in_flight.saturating_add(self.mss) > self.cwnd;
        let is_first = self.bytes_in_flight == sent_bytes;
        self.flights.on_sent(pkt_num, is_first, now);
        self.cycle_use.record(sent_bytes, window_filled);
        self.round_use.record(sent_bytes, window_filled);
        self.sent_since_restart = self.sent_since_restart.saturating_add(sent_bytes);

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
        self.path_cycle.acked = self.path_cycle.acked.saturating_add(acked_bytes);
        self.round_loss.acked += acked_bytes;
        self.bbr3_on_ack(acked_bytes, now);

        let decay = 1.0 - self.loss_alpha;
        self.loss_acked = self.loss_acked * decay + acked_bytes as f32;
        self.loss_lost *= decay;
    }

    fn on_loss(&mut self, lost_bytes: usize, now: Instant) {
        self.on_loss_packet(0, lost_bytes, now);
    }

    fn on_loss_packet(&mut self, packet_num: u64, lost_bytes: usize, _now: Instant) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);
        self.path_cycle.lost = self.path_cycle.lost.saturating_add(lost_bytes);
        self.round_loss.lost += lost_bytes;
        self.flights.on_lost(lost_bytes);

        if let Some(ref cb) = self.fec_on_lost {
            cb(packet_num, lost_bytes);
        }

        let decay = 1.0 - self.loss_alpha;
        self.loss_acked *= decay;
        self.loss_lost = self.loss_lost * decay + lost_bytes as f32;
    }

    fn update_rtt(&mut self, rtt: Duration) {
        // Compatibility callers do not provide a sample timestamp. Preserve
        // the duration and the non-expiry part of min-RTT tracking without
        // introducing an ambient clock read.
        Bbr3::update_rtt_at(self, rtt, self.probe_rtt_min_stamp);
    }

    fn update_rtt_at(&mut self, rtt: Duration, now: Instant) {
        Bbr3::update_rtt_at(self, rtt, now);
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
        // Restart the bandwidth model from scratch (RFC 9002 sec. 7.6 allows a full
        // reset). Keep model-reset semantics explicit instead of routing this
        // through the public window setter.
        self.state = State::Startup;
        self.sent_since_restart = 0;
        self.btlbw = 0;
        self.path_cycle = PathCycle::default();
        self.round_loss = RoundLoss::default();
        self.aggregation.reset();
        self.full_bw = 0;
        self.full_bw_reached = false;
        self.full_bw_count = 0;
        self.cwnd = min_cwnd.max(self.mss * 2);
        self.min_cwnd = self.cwnd.max(self.mss * 4);
        self.pacing_gain = STARTUP_PACING_GAIN;
        self.startup_pacing_floor =
            Self::startup_pacing_rate(self.cwnd, self.rtt, self.pacing_gain);
        self.pacing_rate = self.startup_pacing_floor;
        // The path may have changed meanwhile, so its next round trip counts as the shortest one (RFC 9002, section 5.2).
        self.expired_min_rtt = None;
        self.min_rtt_assumed = true;
        self.cwnd_gain = 2.0;
        self.packet_conservation = false;
    }

    fn on_path_change(&mut self, event: PathChangeEvent) {
        self.cwnd = event.congestion_window.max(self.mss * 2);
        self.min_cwnd = event.probe_target.max(self.cwnd).max(self.mss * 4);
        self.restored_min_cwnd = self.min_cwnd;
        self.ack_epoch_acked = 0;
        self.extra_acked = 0;
        self.aggregation.reset();
        self.epoch_start = false;
        self.idle_restart = false;
        self.probe_rtt_done_stamp = None;
        self.probe_rtt_round_done = false;
        self.prior_cwnd = event.probe_target.max(self.cwnd);

        if event.kind == PathChangeKind::NewAddress {
            self.state = State::Startup;
            self.pacing_gain = STARTUP_PACING_GAIN;
            self.cwnd_gain = 2.0;
            self.btlbw = 0;
            self.path_cycle = PathCycle::default();
            self.round_loss = RoundLoss::default();
            self.min_rtt = event.validation_rtt;
            self.min_rtt_assumed = true;
            self.expired_min_rtt = None;
            self.probed_min_rtt = None;
            self.trusted_until = None;
            self.rtt = event.validation_rtt;
            self.rtt_var = event.validation_rtt / 2;
            self.loss_acked = 0.0;
            self.loss_lost = 0.0;
            self.packet_conservation = false;
            self.full_bw_reached = false;
            self.full_bw = 0;
            self.full_bw_count = 0;
            self.cycle_index = 0;
            self.cycle_stamp = event.now;
            self.probe_rtt_min_stamp = event.now;
            self.min_rtt_expired = false;
            self.delivered = 0;
            self.delivered_time = event.now;
            self.rate_window_acked = 0;
            self.flights = FlightLimit::new(event.now);
            self.app_limited = 0;
            self.round_count = 0;
            self.round_start = false;
            self.next_round_delivered = 0;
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
        self.min_cwnd = self.cwnd.max(self.mss * 4);
        self.restored_min_cwnd = self.min_cwnd;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_in_startup() {
        let bbr = Bbr3::new(12_000, 1200);
        assert_eq!(bbr.state, State::Startup);
        assert!(bbr.cwnd() >= 12_000);
        assert_eq!(
            bbr.pacing_rate(),
            Some(Bbr3::startup_pacing_rate(12_000, INITIAL_RTT, STARTUP_PACING_GAIN))
        );
    }

    #[test]
    fn slow_first_ack_does_not_collapse_startup_pacing() {
        let mut bbr = Bbr3::new(12_000, 1200);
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
        let mut bbr = Bbr3::new(12_000, 1200);
        let now = Instant::now();
        bbr.on_packet_sent(1, 1200, now);
        bbr.on_ack(1200, now);
        // BBR3 cwnd is BDP-based (not additive like Reno); it may shrink
        // toward the BDP estimate, but must stay >= 4*MSS minimum.
        assert!(bbr.cwnd() >= 1200 * 4);
    }

    #[test]
    fn loss_does_not_panic() {
        let mut bbr = Bbr3::new(12_000, 1200);
        let now = Instant::now();
        bbr.on_packet_sent(1, 1200, now);
        bbr.on_loss(1200, now);
        assert!(bbr.cwnd() > 0);
    }

    #[test]
    fn btlbw_updates_after_delivery_rate_measurement() {
        // Verifies the delivery-rate fix: btlbw must be > 0 after ACKs with
        // real time gaps (send_time != ack_time).
        let mut bbr = Bbr3::new(50_000, 1200);
        let t0 = Instant::now();
        let rtt = Duration::from_millis(20);
        for i in 0..5_u32 {
            bbr.on_packet_sent(i as u64, 12_000, t0 + rtt * i);
            bbr.on_ack(12_000, t0 + rtt * i + rtt);
        }
        assert!(bbr.btlbw > 0, "btlbw must be non-zero after ACKs with time delta");
    }

    #[test]
    fn send_events_do_not_count_as_delivered_or_reset_delivery_clock() {
        let mut bbr = Bbr3::new(50_000, 1200);
        let delivered_before = bbr.delivered;
        let delivery_clock_before = bbr.delivered_time;

        bbr.on_packet_sent(1, 12_000, delivery_clock_before + Duration::from_millis(100));

        assert_eq!(bbr.delivered, delivered_before);
        assert_eq!(bbr.delivered_time, delivery_clock_before);
    }

    #[test]
    fn send_to_ack_gap_does_not_create_a_false_bandwidth_spike() {
        let mut bbr = Bbr3::new(50_000, 1200);
        let start = bbr.delivered_time;
        bbr.on_packet_sent(1, 1200, start + Duration::from_millis(100));
        bbr.on_ack(1200, start + Duration::from_millis(101));

        assert!(bbr.btlbw < 100_000, "send timestamp must not become the delivery-rate clock");
    }

    #[test]
    fn delivery_time_advances_only_on_ack_samples() {
        let mut bbr = Bbr3::new(50_000, 1200);
        let start = bbr.delivered_time;
        let sent_at = start + Duration::from_millis(100);
        let acked_at = sent_at + Duration::from_millis(1);

        bbr.on_packet_sent(1, 1200, sent_at);
        assert_eq!(bbr.delivered_time, start);

        bbr.on_ack(1200, acked_at);
        assert_eq!(bbr.delivered_time, acked_at);
        assert!(
            (11_800..=12_000).contains(&bbr.btlbw),
            "delivery rate must use the 101 ms ACK interval, got {}",
            bbr.btlbw
        );
    }

    #[test]
    fn delivery_rate_not_capped_by_ack_frame_spacing() {
        // Regression guard: a per-ACK sample with a 1 ms elapsed floor caps the
        // estimate at frame_bytes * 1k/s. With the default 2-packet ACK policy
        // that is ~2.9 MB/s and pacing converges to that fixed point on any
        // sub-millisecond-RTT path. The windowed estimator must observe the
        // real ~14.5 MB/s stream below.
        let mut bbr = Bbr3::new(50_000, 1200);
        let t0 = bbr.delivered_time;
        let spacing = Duration::from_micros(200);
        for i in 0..200_u64 {
            let sent_at = t0 + spacing * i as u32;
            bbr.on_packet_sent(i, 2912, sent_at);
            // ACK every 2 packets every 200µs -> true rate ~14.5 MB/s.
            bbr.on_ack(2912, sent_at + spacing);
        }
        assert!(
            bbr.btlbw > 8_000_000,
            "windowed delivery rate must exceed the old per-ACK ceiling, got {} B/s",
            bbr.btlbw
        );
    }

    #[test]
    fn delivery_window_accumulates_across_dense_acks() {
        // The window anchor only advances once a full window elapsed: a single
        // sub-window ACK must keep accumulating bytes without producing a
        // quantized sample.
        let mut bbr = Bbr3::new(50_000, 1200);
        let t0 = bbr.delivered_time;
        bbr.on_ack(2912, t0 + Duration::from_micros(400));
        assert_eq!(bbr.rate_window_acked, 2912);
        assert_eq!(bbr.delivered_time, t0);
        bbr.on_ack(2912, t0 + Duration::from_micros(1100));
        assert_eq!(bbr.rate_window_acked, 0);
        assert_eq!(bbr.delivered_time, t0 + Duration::from_micros(1100));
        // 5824 B over 1.1 ms -> ~5.3 MB/s, above any per-frame ceiling.
        assert!(
            (5_000_000..=5_600_000).contains(&bbr.btlbw),
            "unexpected windowed rate {} B/s",
            bbr.btlbw
        );
    }

    #[test]
    fn ordinary_ack_does_not_collapse_below_initial_window() {
        let mut bbr = Bbr3::new(50_000, 1200);
        let start = bbr.delivered_time;
        bbr.on_packet_sent(1, 1200, start);
        bbr.on_ack(1200, start + Duration::from_millis(100));

        assert_eq!(bbr.cwnd(), 50_000);
    }

    #[test]
    fn pacing_rate_nonzero_after_convergence() {
        // Pacing rate is btlbw * pacing_gain; both must be > 0 once bandwidth
        // is estimated. Regression guard for the delivered_time ordering bug.
        let mut bbr = Bbr3::new(50_000, 1200);
        let t0 = Instant::now();
        let rtt = Duration::from_millis(20);
        for i in 0..10_u32 {
            bbr.on_packet_sent(i as u64, 12_000, t0 + rtt * i);
            bbr.on_ack(12_000, t0 + rtt * i + rtt);
        }
        assert!(bbr.pacing_rate().unwrap_or(0) > 0, "pacing_rate must be > 0 after enough ACKs");
    }

    #[test]
    fn state_machine_exits_startup_on_bw_plateau() {
        // After enough rounds without 25% BW growth (BW_PROBE_UP_ROUNDS = 3),
        // full_bw_reached is set and state transitions to Drain.
        let mut bbr = Bbr3::new(50_000, 1200);
        let t0 = Instant::now();
        let rtt = Duration::from_millis(20);
        bbr.update_rtt(rtt);
        // Send/ACK at constant rate - no growth - should hit plateau after 3+ rounds
        for i in 0..20_u32 {
            bbr.on_packet_sent(i as u64, 12_000, t0 + rtt * i);
            bbr.on_ack(12_000, t0 + rtt * i + rtt);
        }
        // Should have left Startup (either Drain or ProbeBW/ProbeRTT)
        assert!(
            !matches!(bbr.state, State::Startup),
            "BBR3 must exit Startup after bandwidth plateau"
        );
    }

    #[test]
    fn bytes_in_flight_tracks_send_and_ack() {
        let mut bbr = Bbr3::new(50_000, 1200);
        let now = Instant::now();
        assert_eq!(bbr.bytes_in_flight(), 0);
        bbr.on_packet_sent(1, 3600, now);
        assert_eq!(bbr.bytes_in_flight(), 3600);
        bbr.on_ack(1200, now + Duration::from_millis(20));
        assert_eq!(bbr.bytes_in_flight(), 2400);
        bbr.on_ack(2400, now + Duration::from_millis(40));
        assert_eq!(bbr.bytes_in_flight(), 0);
    }

    #[test]
    fn bytes_in_flight_send_saturates_at_usize_max() {
        let mut bbr = Bbr3::new(12_000, 1200);
        bbr.bytes_in_flight = usize::MAX - 10;
        bbr.on_packet_sent(1, 20, Instant::now());
        assert_eq!(bbr.bytes_in_flight(), usize::MAX);
    }

    #[test]
    fn min_rtt_window_replaces_stale_sample() {
        let mut bbr = Bbr3::new(12_000, 1200);
        bbr.min_rtt_window = Duration::from_millis(10);
        let initial_stamp = bbr.probe_rtt_min_stamp;
        bbr.update_rtt_at(Duration::from_millis(20), initial_stamp + Duration::from_millis(1));
        let sample_stamp = bbr.probe_rtt_min_stamp;

        bbr.update_rtt_at(Duration::from_millis(50), sample_stamp + Duration::from_millis(11));

        assert_eq!(bbr.min_rtt, Duration::from_millis(50));
        assert!(!bbr.min_rtt_expired);
        assert_eq!(bbr.probe_rtt_min_stamp, sample_stamp + Duration::from_millis(11));
    }

    #[test]
    fn set_cwnd_preserves_min_rtt_sample() {
        let mut bbr = Bbr3::new(12_000, 1200);
        bbr.min_rtt = Duration::from_millis(25);
        bbr.set_cwnd(24_000);
        assert_eq!(bbr.min_rtt, Duration::from_millis(25));
    }

    #[test]
    fn can_send_respects_cwnd() {
        let mut bbr = Bbr3::new(12_000, 1200);
        let now = Instant::now();
        bbr.on_packet_sent(1, 12_000, now);
        assert!(!bbr.can_send(1), "must not send when cwnd is full");
        bbr.on_ack(12_000, now + Duration::from_millis(20));
        assert!(bbr.can_send(1200), "must allow send after window clears");
    }

    #[test]
    fn send_quantum_capped_at_3mss() {
        let bbr = Bbr3::new(100_000, 1200);
        assert_eq!(bbr.send_quantum(), 3 * 1200);
    }

    #[test]
    fn loss_rate_tracking() {
        let mut bbr = Bbr3::new(12_000, 1200);
        let now = Instant::now();
        bbr.on_packet_sent(1, 6000, now);
        bbr.on_ack(3000, now + Duration::from_millis(20));
        bbr.on_loss(3000, now + Duration::from_millis(20));
        let lr = bbr.loss_rate();
        assert!(lr > 0.0);
        assert!(lr <= 1.0);
    }

    #[test]
    fn fec_callbacks_work() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        let mut bbr = Bbr3::new(12_000, 1200);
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
    fn probe_rtt_entered_and_cwnd_floor_holds() {
        // Verify that entering ProbeRTT does not drop cwnd below 4*MSS floor.
        // The cwnd is recalculated each on_ack cycle so the floor comes from
        // the max(target_cwnd, mss*4) at the end of bbr3_on_ack.
        let mut bbr = Bbr3::new(50_000, 1200);
        let t0 = Instant::now();
        let rtt = Duration::from_millis(20);
        // Converge to ProbeBW first
        for i in 0..10_u32 {
            bbr.on_packet_sent(i as u64, 12_000, t0 + rtt * i);
            bbr.on_ack(12_000, t0 + rtt * i + rtt);
        }
        // Trigger ProbeRTT by advancing time past MIN_RTT_WIN
        let probe_offset = super::super::DEFAULT_MIN_RTT_WINDOW + Duration::from_secs(1);
        bbr.on_packet_sent(100, 1200, t0 + probe_offset);
        bbr.on_ack(1200, t0 + probe_offset + rtt);
        // cwnd must always be at or above 4*MSS regardless of state
        assert!(bbr.cwnd() >= bbr.mss * 4, "cwnd must not drop below 4*MSS floor");
    }

    #[test]
    fn drain_exits_to_probebw_when_inflight_drains() {
        // Verify that when in Drain, bytes_in_flight <= BDP triggers ProbeBW.
        let mut bbr = Bbr3::new(50_000, 1200);
        let t0 = Instant::now();
        let rtt = Duration::from_millis(20);
        bbr.update_rtt(rtt);
        // Get out of Startup
        for i in 0..20_u32 {
            bbr.on_packet_sent(i as u64, 12_000, t0 + rtt * i);
            bbr.on_ack(12_000, t0 + rtt * i + rtt);
        }
        // If we landed in Drain, ACK enough to drain inflight and trigger ProbeBW
        if matches!(bbr.state, State::Drain) {
            let ack_t = t0 + rtt * 20;
            bbr.on_ack(bbr.bytes_in_flight().saturating_sub(100), ack_t);
            // Should now be in ProbeBW
            assert!(
                matches!(bbr.state, State::ProbeBw | State::ProbeRtt),
                "BBR3 must leave Drain once inflight drops below BDP"
            );
        } else {
            // Already in ProbeBW - the drain completed during convergence
            assert!(!matches!(bbr.state, State::Startup), "BBR3 must not be stuck in Startup");
        }
    }
}
