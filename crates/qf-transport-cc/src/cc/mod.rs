//! Pluggable congestion control framework.
//!
//! Provides a [`CongestionController`] trait implemented by Reno, CUBIC, BBR2,
//! and BBR3.

pub mod bbr2;
pub mod bbr3;
pub mod cubic;
mod delivery_rate;
pub mod reno;

use std::sync::Arc;
use std::time::{Duration, Instant};

/// Default BBR minimum-RTT filter window.
pub(crate) const DEFAULT_MIN_RTT_WINDOW: Duration = Duration::from_secs(10);

pub(crate) fn configured_min_rtt_window_with_snapshot(
    environment: &qf_common::env_utils::EnvSnapshot,
) -> Duration {
    match environment.parse::<u64>("QUICFUSCATE_BBR_MIN_RTT_WINDOW_MS") {
        Some(millis) if millis > 0 => Duration::from_millis(millis),
        Some(_) => {
            log::warn!("QUICFUSCATE_BBR_MIN_RTT_WINDOW_MS must be positive; retaining the default");
            DEFAULT_MIN_RTT_WINDOW
        }
        None => DEFAULT_MIN_RTT_WINDOW,
    }
}

/// Shortest time over which a delivery rate is measured. It must exceed the usual ACK spacing on
/// fast paths, or the frame arrival quantizes the rate.
const MIN_RATE_WINDOW: Duration = Duration::from_millis(1);

/// Largest burst of a paced sender, as in the BBR draft (`draft-ietf-ccwg-bbr`, send quantum).
const PACED_BURST_MAX: usize = 64 * 1024;
/// RFC 9002, section 7.7: a burst of a loss based controller stays within the initial window.
const LOSS_BASED_BURST_PACKETS: usize = 10;

/// Bytes that may leave at once before the sender pauses: what the rate carries in a millisecond.
///
/// Timers of the event loop have that resolution. A fast link with smaller bursts would wait for a
/// timer after every few packets and never reach its rate. A slow link keeps three packets.
fn paced_burst(cwnd: usize, mss: usize, rate: u64, limit: usize) -> usize {
    let per_millisecond = usize::try_from(rate / 1_000).unwrap_or(usize::MAX);
    per_millisecond.min(limit).max(3 * mss).min(cwnd)
}

/// Time over which a delivery rate is measured on a path with this minimum RTT.
///
/// The bandwidth is the largest recent rate, so a short window turns every timing error into
/// bandwidth that does not exist, and into a queue that stays.
pub(crate) fn rate_window(min_rtt: Duration) -> Duration {
    (min_rtt / 4).max(MIN_RATE_WINDOW)
}

/// Window beyond two bandwidth-delay products. One ACK can cover eight packets, and on a short
/// path that is more than the whole product. Pacing keeps this room from becoming a queue.
const ACK_ROOM_PACKETS: usize = 8;

/// Queue that proves a slower or longer path. Less is ordinary jitter.
const STANDING_QUEUE: Duration = Duration::from_millis(5);
/// Fewest packets that give a usable loss share.
const LOSS_SAMPLE_PACKETS: usize = 32;

/// Loss of the rounds of Startup. A radio link loses packets at every speed. A queue that overflows suddenly loses much more
/// than in the round before, because Startup then sends more than twice what the path carries.
#[derive(Debug, Default)]
struct RoundLoss {
    acked: usize,
    lost: usize,
    previous: Option<f64>,
}

impl RoundLoss {
    /// How much more than in the round before is an overflow.
    const JUMP: f64 = 0.2;

    /// Share of lost packets in this round, none as long as too few are known.
    fn share(&self, mss: usize) -> Option<f64> {
        let known = self.acked + self.lost;
        (known >= LOSS_SAMPLE_PACKETS * mss).then(|| self.lost as f64 / known as f64)
    }

    /// The same for a round of any size, if something else speaks for a full queue as well.
    fn exceeds(&self, share: f64) -> bool {
        self.lost as f64 > (self.acked + self.lost) as f64 * share
    }

    fn overflows(&self, mss: usize) -> bool {
        let jumps = |loss: f64| self.previous.is_some_and(|before| loss > before + Self::JUMP);
        self.share(mss).is_some_and(jumps)
    }

    fn next_round(&mut self, mss: usize) {
        *self = Self { previous: self.share(mss).or(self.previous), ..Self::default() };
    }
}

/// Queue that no delayed acknowledgement explains: the longest delay of a receiver is 25 ms.
const UNDENIABLE_QUEUE: Duration = Duration::from_millis(30);
/// Cycles in a row with a standing queue before the minimum RTT is measured again. A slower path
/// lowers the bandwidth estimate within two cycles, and its queue is gone by then.
const QUEUED_CYCLES: u32 = 4;

/// Measures how much more than the bandwidth a clump of acknowledgements brings at once. A radio link holds them back and
/// then delivers all of them. Until the next clump nothing is acknowledged, so that much more has to be on its way
/// (`extra_acked` of the BBR draft).
#[derive(Debug, Clone, Copy)]
struct AckAggregation {
    since: Instant,
    acked: u64,
    /// The most in this period and in the two before.
    most: [u64; 3],
    period_began: Instant,
}

impl AckAggregation {
    /// Clumps of a longer time are an outage and no aggregation.
    const LONGEST: Duration = Duration::from_millis(100);

    fn new(now: Instant) -> Self {
        Self { since: now, acked: 0, most: [0; 3], period_began: now }
    }

    fn on_acked(&mut self, bytes: usize, bandwidth: u64, round_trip: Duration, now: Instant) {
        let expected = bandwidth as f64 * now.saturating_duration_since(self.since).as_secs_f64();
        if self.acked as f64 <= expected {
            self.since = now;
            self.acked = 0;
        }
        self.acked += bytes as u64;
        let expected = bandwidth as f64 * now.saturating_duration_since(self.since).as_secs_f64();
        let limit = bandwidth as f64 * Self::LONGEST.as_secs_f64();
        let extra = (self.acked as f64 - expected).min(limit).max(0.0) as u64;
        if now.saturating_duration_since(self.period_began) > (round_trip * 5).max(Self::LONGEST) {
            self.most = [0, self.most[0], self.most[1]];
            self.period_began = now;
        }
        self.most[0] = self.most[0].max(extra);
    }

    /// Window that keeps the path busy between two clumps, given the bandwidth-delay product and the window so far. That one
    /// has room for more than one round trip, which already covers short clumps. What a single ACK frame brings at once has its
    /// own room, [`ACK_ROOM_PACKETS`].
    fn widen(&self, window: usize, bdp: usize, mss: usize) -> usize {
        // A single train of packets is no property of the path, so a second one has to confirm it. That one may be smaller,
        // because the clumps grow with the speed.
        let [.., second, largest] = {
            let mut sorted = self.most;
            sorted.sort_unstable();
            sorted
        };
        let extra = largest.min(4 * second) as usize;
        window.max(bdp + extra.saturating_sub(ACK_ROOM_PACKETS * mss))
    }

    /// The path may be another one now.
    fn reset(&mut self) {
        self.most = [0; 3];
        self.acked = 0;
    }
}

/// Whether packets wait on the path at all. Without a queue a bandwidth estimate that is a little too high does no harm. It
/// keeps the sender ahead of its acknowledgements: on a fast link with 1% loss BBR3 is an eighth faster with it.
pub(crate) fn has_any_queue(min_rtt: Duration, rtt: Duration) -> bool {
    rtt > min_rtt + (min_rtt / 8).max(Duration::from_millis(1))
}

pub(crate) fn rtt_has_grown(before: Duration, now: Duration) -> bool {
    now > before + STANDING_QUEUE.max(before / 4)
}

/// Watches whether the RTT of whole gain cycles stays above the known minimum.
///
/// A longer route looks like a queue that never empties. The old minimum would keep the window
/// too small until it expires.
#[derive(Debug, Clone, Copy)]
pub(crate) struct QueueWatch {
    cycle_min_rtt: Option<Duration>,
    queued_cycles: u32,
    queued_since: Instant,
}

impl QueueWatch {
    pub(crate) fn new(now: Instant) -> Self {
        Self { cycle_min_rtt: None, queued_cycles: 0, queued_since: now }
    }

    pub(crate) fn record(&mut self, rtt: Duration) {
        self.cycle_min_rtt = Some(self.cycle_min_rtt.map_or(rtt, |min| min.min(rtt)));
    }

    /// End a gain cycle and tell whether its queue never emptied. The delayed ACK of a lone packet
    /// looks like a queue, so a quiet cycle says nothing unless the queue is longer than any delay.
    /// A path that became much slower makes the application look quiet, too.
    pub(crate) fn end_cycle(&mut self, min_rtt: Duration, quiet: bool, now: Instant) -> bool {
        let lowest = self.cycle_min_rtt.take();
        let queued = lowest.is_some_and(|rtt| {
            rtt_has_grown(min_rtt, rtt) && (!quiet || rtt > min_rtt + UNDENIABLE_QUEUE)
        });
        if !queued {
            self.queued_cycles = 0;
        } else {
            if self.queued_cycles == 0 {
                self.queued_since = now;
            }
            self.queued_cycles += 1;
        }
        queued
    }

    pub(crate) fn doubts_min_rtt(&self, rtt: Duration, now: Instant) -> bool {
        self.queued_cycles >= QUEUED_CYCLES
            && now.saturating_duration_since(self.queued_since) >= rtt * 4
    }
}

/// A sender that used less than this share of its pacing had too little data to measure the path.
const QUIET_SHARE: f64 = 0.25;

/// What the application sent since a point in time.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SendUse {
    since: Instant,
    sent: usize,
    window_filled: bool,
}

impl SendUse {
    pub(crate) fn new(now: Instant) -> Self {
        Self { since: now, sent: 0, window_filled: false }
    }

    pub(crate) fn record(&mut self, bytes: usize, window_filled: bool) {
        self.sent = self.sent.saturating_add(bytes);
        self.window_filled |= window_filled;
    }

    pub(crate) fn is_quiet(&self, pacing_rate: u64, now: Instant) -> bool {
        let allowed = pacing_rate as f64 * now.saturating_duration_since(self.since).as_secs_f64();
        !self.window_filled && (self.sent as f64) < allowed * QUIET_SHARE
    }
}

/// Selectable congestion control algorithm.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    /// TCP New Reno (RFC 6582) - conservative AIMD baseline.
    Reno,
    /// CUBIC (RFC 9438) - cubic window growth with TCP friendliness.
    Cubic,
    /// BBR v2 (IETF draft-ietf-ccwg-bbr) - loss-aware model-based CC.
    Bbr2,
    /// BBR v3 with stealth browser-profile shaping (recommended, default).
    #[default]
    Bbr3,
}

/// Relationship between the validated candidate and the active network path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathChangeKind {
    /// Only a UDP port changed while both endpoint IP addresses stayed constant.
    PortRebinding,
    /// At least one endpoint IP address changed, creating a genuinely new path.
    NewAddress,
}

/// Validated path transition delivered atomically to every congestion controller.
///
/// `validation_rtt` is an initial estimate from PATH_CHALLENGE/PATH_RESPONSE,
/// not an RTT sample. `congestion_window` is the post-transition window and
/// `probe_target` is the canonical slow-start or model-recovery boundary.
#[derive(Debug, Clone, Copy)]
pub struct PathChangeEvent {
    pub kind: PathChangeKind,
    pub validation_rtt: Duration,
    pub congestion_window: usize,
    pub probe_target: usize,
    pub now: Instant,
}

/// Core congestion controller interface.
///
/// Every CC algorithm implements this trait. [`Recovery`](super::recovery::Recovery)
/// dispatches through an enum wrapper for zero-vtable hot-path performance.
pub trait CongestionController: Send {
    /// Record a sent packet for delivery tracking and FEC callbacks.
    fn on_packet_sent(&mut self, pkt_num: u64, sent_bytes: usize, now: Instant);

    /// Process an ACK: update bandwidth estimate, cwnd, pacing rate.
    fn on_ack(&mut self, acked_bytes: usize, now: Instant);

    /// Process an ACK that names `newest` and no later packet for the first time. Controllers that measure the bandwidth
    /// override this.
    fn on_ack_of(&mut self, _newest: u64, acked_bytes: usize, now: Instant) {
        self.on_ack(acked_bytes, now);
    }

    /// Whether the controller still doubles its speed to find the bandwidth of the path.
    fn seeks_bandwidth(&self) -> bool {
        false
    }

    /// Record a loss event (unknown packet number).
    fn on_loss(&mut self, lost_bytes: usize, now: Instant);

    /// Record a loss event with known packet number for FEC callbacks.
    fn on_loss_packet(&mut self, packet_num: u64, lost_bytes: usize, now: Instant);

    /// Update the RTT estimate from a new sample.
    fn update_rtt(&mut self, rtt: Duration);

    /// Update the RTT estimate with the protocol timestamp of the sample.
    ///
    /// Controllers with time-sensitive minimum-RTT state override this method.
    /// The compatibility default preserves controllers that only consume the
    /// duration while keeping timestamp ownership in the caller.
    fn update_rtt_at(&mut self, rtt: Duration, _now: Instant) {
        self.update_rtt(rtt);
    }

    /// Take a configured RTT until the first one is measured.
    fn assume_rtt(&mut self, rtt: Duration, now: Instant) {
        self.update_rtt_at(rtt, now);
    }

    /// Update the EWMA RTT variance (RFC 6298 `rttvar`, propagated by
    /// [`Recovery`](super::recovery::Recovery)). Default no-op: controllers
    /// without variance consumers ignore it.
    fn update_rtt_var(&mut self, _rtt_var: Duration) {}

    /// Remove bytes from in-flight accounting without a loss response
    /// (RFC 9002 sec. 6.2.2 key-discard rule: discarded spaces are neither
    /// lost nor acknowledged).
    fn discard_in_flight(&mut self, bytes: usize);

    /// Persistent congestion response (RFC 9002 sec. 7.6): collapse to the minimum
    /// window; controllers MAY reset model state. Default: window clamp only.
    fn on_persistent_congestion(&mut self, min_cwnd: usize) {
        self.set_cwnd(min_cwnd);
    }

    /// Apply one validated path transition, including path-specific model reset.
    fn on_path_change(&mut self, event: PathChangeEvent);

    /// Current congestion window in bytes.
    fn cwnd(&self) -> usize;

    /// Set the congestion window directly (used on path migration).
    /// The CC should accept the new value and continue from it.
    fn set_cwnd(&mut self, cwnd: usize);

    /// Bytes currently in flight (unacknowledged).
    fn bytes_in_flight(&self) -> usize;

    /// Current pacing rate in bytes/sec, if applicable.
    fn pacing_rate(&self) -> Option<u64>;

    /// Smoothed loss rate [0.0, 1.0].
    fn loss_rate(&self) -> f32;

    /// Maximum segment size.
    fn mss(&self) -> usize;

    /// Send quantum (max burst size) in bytes.
    fn send_quantum(&self) -> usize;

    /// Whether `sz` additional bytes fit within the congestion window.
    fn can_send(&self, sz: usize) -> bool;

    /// Register FEC integration callbacks for packet send and loss events.
    fn set_fec_callbacks(
        &mut self,
        on_sent: Arc<dyn Fn(u64, usize) + Send + Sync>,
        on_lost: Arc<dyn Fn(u64, usize) + Send + Sync>,
    );
}

/// Enum-dispatch wrapper for hot-path performance (no vtable indirection).
#[doc(hidden)]
pub enum CcImpl {
    Reno(reno::Reno),
    Cubic(cubic::Cubic),
    Bbr2(bbr2::Bbr2),
    Bbr3(bbr3::Bbr3),
}

#[doc(hidden)]
pub fn create_with_snapshot_and_clock(
    algo: Algorithm,
    initial_cwnd: usize,
    mss: usize,
    environment: &qf_common::env_utils::EnvSnapshot,
    clock: &qf_common::time_source::ProtocolClock,
) -> CcImpl {
    match algo {
        Algorithm::Reno => CcImpl::Reno(reno::Reno::new(initial_cwnd, mss)),
        Algorithm::Cubic => CcImpl::Cubic(cubic::Cubic::new_with_clock(initial_cwnd, mss, clock)),
        Algorithm::Bbr2 => CcImpl::Bbr2(bbr2::Bbr2::new_with_snapshot_and_clock(
            initial_cwnd,
            mss,
            environment,
            clock,
        )),
        Algorithm::Bbr3 => CcImpl::Bbr3(bbr3::Bbr3::new_with_snapshot_and_clock(
            initial_cwnd,
            mss,
            environment,
            clock,
        )),
    }
}

/// Forward all CongestionController calls through the enum dispatch.
macro_rules! cc_dispatch {
    ($self:expr, $method:ident $(, $arg:expr)*) => {
        match $self {
            CcImpl::Reno(cc) => cc.$method($($arg),*),
            CcImpl::Cubic(cc) => cc.$method($($arg),*),
            CcImpl::Bbr2(cc) => cc.$method($($arg),*),
            CcImpl::Bbr3(cc) => cc.$method($($arg),*),
        }
    };
}

impl CongestionController for CcImpl {
    fn on_packet_sent(&mut self, pkt_num: u64, sent_bytes: usize, now: Instant) {
        cc_dispatch!(self, on_packet_sent, pkt_num, sent_bytes, now);
    }
    fn on_ack(&mut self, acked_bytes: usize, now: Instant) {
        cc_dispatch!(self, on_ack, acked_bytes, now);
    }
    fn on_ack_of(&mut self, newest: u64, acked_bytes: usize, now: Instant) {
        cc_dispatch!(self, on_ack_of, newest, acked_bytes, now);
    }
    fn on_loss(&mut self, lost_bytes: usize, now: Instant) {
        cc_dispatch!(self, on_loss, lost_bytes, now);
    }
    fn on_loss_packet(&mut self, packet_num: u64, lost_bytes: usize, now: Instant) {
        cc_dispatch!(self, on_loss_packet, packet_num, lost_bytes, now);
    }
    fn update_rtt(&mut self, rtt: Duration) {
        cc_dispatch!(self, update_rtt, rtt);
    }
    fn update_rtt_at(&mut self, rtt: Duration, now: Instant) {
        cc_dispatch!(self, update_rtt_at, rtt, now);
    }
    fn assume_rtt(&mut self, rtt: Duration, now: Instant) {
        cc_dispatch!(self, assume_rtt, rtt, now);
    }
    fn update_rtt_var(&mut self, rtt_var: Duration) {
        cc_dispatch!(self, update_rtt_var, rtt_var);
    }
    fn discard_in_flight(&mut self, bytes: usize) {
        cc_dispatch!(self, discard_in_flight, bytes);
    }
    fn on_persistent_congestion(&mut self, min_cwnd: usize) {
        cc_dispatch!(self, on_persistent_congestion, min_cwnd);
    }
    fn on_path_change(&mut self, event: PathChangeEvent) {
        cc_dispatch!(self, on_path_change, event);
    }
    fn cwnd(&self) -> usize {
        cc_dispatch!(self, cwnd)
    }
    fn set_cwnd(&mut self, cwnd: usize) {
        cc_dispatch!(self, set_cwnd, cwnd)
    }
    fn bytes_in_flight(&self) -> usize {
        cc_dispatch!(self, bytes_in_flight)
    }
    fn pacing_rate(&self) -> Option<u64> {
        cc_dispatch!(self, pacing_rate)
    }
    fn seeks_bandwidth(&self) -> bool {
        cc_dispatch!(self, seeks_bandwidth)
    }
    fn loss_rate(&self) -> f32 {
        cc_dispatch!(self, loss_rate)
    }
    fn mss(&self) -> usize {
        cc_dispatch!(self, mss)
    }
    fn send_quantum(&self) -> usize {
        cc_dispatch!(self, send_quantum)
    }
    fn can_send(&self, sz: usize) -> bool {
        cc_dispatch!(self, can_send, sz)
    }
    fn set_fec_callbacks(
        &mut self,
        on_sent: Arc<dyn Fn(u64, usize) + Send + Sync>,
        on_lost: Arc<dyn Fn(u64, usize) + Send + Sync>,
    ) {
        cc_dispatch!(self, set_fec_callbacks, on_sent, on_lost);
    }
}

#[cfg(test)]
mod link_tests;

#[cfg(test)]
mod burst_tests {
    use super::*;

    #[test]
    fn a_burst_lasts_a_millisecond_within_its_limits() {
        const MSS: usize = 1200;
        let bbr = |rate| paced_burst(1_000_000, MSS, rate, PACED_BURST_MAX);
        assert_eq!(bbr(0), 3 * MSS);
        assert_eq!(bbr(3_600_000), 3 * MSS);
        assert_eq!(bbr(12_500_000), 12_500);
        assert_eq!(bbr(u64::MAX), PACED_BURST_MAX);
        assert_eq!(paced_burst(2_000, MSS, u64::MAX, PACED_BURST_MAX), 2_000);
        let cubic = paced_burst(1_000_000, MSS, u64::MAX, LOSS_BASED_BURST_PACKETS * MSS);
        assert_eq!(cubic, 12_000);
    }

    #[test]
    fn a_quiet_sender_only_believes_in_a_queue_that_no_ack_delay_explains() {
        let start = Instant::now();
        let known = Duration::from_millis(20);
        let queued = |rtt, quiet| {
            let mut watch = QueueWatch::new(start);
            watch.record(Duration::from_millis(rtt));
            watch.end_cycle(known, quiet, start)
        };
        assert!(!queued(24, false) && queued(40, false));
        assert!(!queued(45, true), "20 ms and a delayed ACK");
        assert!(queued(60, true), "a path that became slower");
    }

    #[test]
    fn every_controller_sizes_its_burst_by_its_rate() {
        let start = Instant::now();
        let round_trip = Duration::from_millis(10);
        for (name, mut cc) in [
            ("reno", CcImpl::Reno(reno::Reno::new(400_000, 1200))),
            ("cubic", CcImpl::Cubic(cubic::Cubic::new(400_000, 1200))),
            ("bbr2", CcImpl::Bbr2(bbr2::Bbr2::new(400_000, 1200))),
            ("bbr3", CcImpl::Bbr3(bbr3::Bbr3::new(400_000, 1200))),
        ] {
            for round in 0..20u32 {
                let now = start + round_trip * round;
                cc.on_packet_sent(u64::from(round), 250_000, now);
                cc.on_ack(250_000, now + round_trip);
            }
            let rate = cc.pacing_rate().unwrap();
            let burst = cc.send_quantum();
            assert!(rate > 12_000_000, "{name} paces at {rate}");
            assert!((12_000..=PACED_BURST_MAX).contains(&burst), "{name} sends {burst} at once");
        }
    }
}
