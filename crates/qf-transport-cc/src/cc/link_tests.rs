//! Every controller on a simulated path: one bottleneck with a queue, random loss and a
//! receiver that acknowledges like ours. Time is simulated, so a result never depends on the host.

use super::*;
use qf_common::env_utils::EnvSnapshot;
use qf_common::time_source::ProtocolClock;
use std::collections::{BTreeMap, VecDeque};

const PACKET: usize = 1_200;
/// Longest time our receiver holds back an acknowledgement.
const ACK_DELAY: Duration = Duration::from_millis(25);

/// One stretch of time on the path.
#[derive(Clone, Copy)]
struct Phase {
    seconds: f64,
    /// Bottleneck in bytes per second.
    rate: f64,
    loss_percent: f64,
    /// Bytes per second that the application has to send. Infinity never runs dry.
    offered: f64,
    /// The phase begins with persistent congestion, which restarts the model.
    restart: bool,
}

/// What one phase achieved after its first `settle` seconds.
#[derive(Clone, Copy, Debug)]
struct Outcome {
    /// Delivered share of what the path or the application allowed.
    used: f64,
    /// Average wait in the bottleneck queue.
    queue_ms: f64,
    /// Packets that did not fit into the queue, as a share of all sent ones.
    overflow: f64,
}

struct Link {
    round_trip: Duration,
    /// Queue size in seconds of the bottleneck rate.
    queue_seconds: f64,
    settle: f64,
    /// Packets per acknowledgement.
    ack_every: usize,
}

struct Sent {
    at: Instant,
    /// When it leaves the bottleneck and how long it waited, or `None` if it was lost.
    arrives: Option<Instant>,
}

impl Link {
    fn run(&self, algorithm: Algorithm, phases: &[Phase]) -> Vec<Outcome> {
        let environment = EnvSnapshot::from_pairs([]);
        let clock = ProtocolClock::default();
        let start = clock.now();
        let mut cc =
            create_with_snapshot_and_clock(algorithm, 32 * PACKET, PACKET, &environment, &clock);
        let mut random = 0x1234_5678u64;
        let mut lossy = move |percent: f64| {
            random = random.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut value = random;
            value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((value ^ (value >> 31)) % 100_000) as f64 / 1_000.0 < percent
        };
        let half = self.round_trip / 2;
        let mut now = start;
        let mut bottleneck_free = start;
        let mut next_release = start;
        let mut burst = 0usize;
        let mut backlog;
        let mut number = 0u64;
        let mut flying: BTreeMap<u64, Sent> = BTreeMap::new();
        let mut arrivals: VecDeque<(Instant, u64)> = VecDeque::new();
        let mut waiting: Vec<u64> = Vec::new();
        let mut ack_due: Option<Instant> = None;
        let mut acks: VecDeque<(Instant, Duration, Vec<u64>)> = VecDeque::new();
        let mut last_arrival = start;
        let mut min_rtt = Duration::MAX;
        let (mut smoothed, mut variance): (Option<Duration>, Duration) = (None, Duration::ZERO);
        let mut outcomes = Vec::new();
        let tick = Duration::from_micros(50);
        for phase in phases {
            let phase_start = now;
            backlog = 0.0;
            if phase.restart {
                cc.on_persistent_congestion(2 * PACKET);
            }
            let end = now + Duration::from_secs_f64(phase.seconds);
            let measured_from = now + Duration::from_secs_f64(self.settle);
            let (mut delivered, mut sent, mut dropped, mut queued) = (0usize, 0u64, 0u64, 0.0);
            while now < end {
                now += tick;
                let measured = now >= measured_from;
                backlog = (backlog + phase.offered * tick.as_secs_f64()).min(4.0e6);
                while arrivals.front().is_some_and(|(at, _)| *at <= now) {
                    let (at, id) = arrivals.pop_front().expect("arrival");
                    delivered += usize::from(measured) * PACKET;
                    waiting.push(id);
                    last_arrival = at;
                    ack_due.get_or_insert(at + ACK_DELAY);
                }
                if waiting.len() >= self.ack_every || ack_due.is_some_and(|due| due <= now) {
                    acks.push_back((
                        now + half,
                        now.saturating_duration_since(last_arrival),
                        std::mem::take(&mut waiting),
                    ));
                    ack_due = None;
                }
                while acks.front().is_some_and(|(at, ..)| *at <= now) {
                    let (_, delay, ids) = acks.pop_front().expect("ack");
                    let largest = *ids.iter().max().expect("packet");
                    if let Some(packet) = flying.get(&largest) {
                        let raw = now.saturating_duration_since(packet.at);
                        // Like the recovery: the reported delay counts only above the minimum.
                        min_rtt = min_rtt.min(raw);
                        let sample = if raw >= min_rtt + delay { raw - delay } else { raw };
                        let average = smoothed.unwrap_or(sample);
                        variance = if smoothed.is_none() {
                            sample / 2
                        } else {
                            (variance * 3 + average.abs_diff(sample)) / 4
                        };
                        smoothed = Some((average * 7 + sample) / 8);
                        cc.update_rtt_at(sample, now);
                        cc.update_rtt_var(variance);
                    }
                    let acked = ids.iter().filter(|id| flying.remove(id).is_some()).count();
                    if acked > 0 {
                        cc.on_ack(acked * PACKET, now);
                    }
                    let lost: Vec<u64> =
                        flying.range(..largest.saturating_sub(2)).map(|(id, _)| *id).collect();
                    for id in lost {
                        // A packet still on its way is only late.
                        if flying[&id].arrives.is_none() {
                            flying.remove(&id);
                            cc.on_loss_packet(id, PACKET, now);
                        }
                    }
                }
                // The tail has no later packet that proves its loss.
                let timeout = smoothed.unwrap_or(self.round_trip) * 3 + ACK_DELAY;
                while let Some((&id, packet)) = flying.first_key_value() {
                    if packet.arrives.is_some() || packet.at + timeout > now {
                        break;
                    }
                    flying.remove(&id);
                    cc.on_loss_packet(id, PACKET, now);
                }
                while next_release <= now && backlog >= PACKET as f64 && cc.can_send(PACKET) {
                    backlog -= PACKET as f64;
                    cc.on_packet_sent(number, PACKET, now);
                    let wait = bottleneck_free.saturating_duration_since(now).as_secs_f64();
                    let full = wait > self.queue_seconds;
                    if measured {
                        sent += 1;
                        dropped += u64::from(full);
                        queued += wait;
                    }
                    let mut arrives = None;
                    if !full {
                        let begin = bottleneck_free.max(now);
                        bottleneck_free =
                            begin + Duration::from_secs_f64(PACKET as f64 / phase.rate);
                        if !lossy(phase.loss_percent) {
                            arrives = Some(bottleneck_free + half);
                            arrivals.push_back((bottleneck_free + half, number));
                        }
                    }
                    flying.insert(number, Sent { at: now, arrives });
                    number += 1;
                    burst += PACKET;
                    if let Some(rate) = cc.pacing_rate() {
                        if burst >= cc.send_quantum() {
                            next_release =
                                now + Duration::from_secs_f64(burst as f64 / rate as f64);
                            burst = 0;
                        }
                    }
                }
            }
            let seconds = (now - phase_start).as_secs_f64() - self.settle;
            let possible = phase.offered.min(phase.rate) * (1.0 - phase.loss_percent / 100.0);
            outcomes.push(Outcome {
                used: delivered as f64 / seconds / possible,
                queue_ms: queued / sent.max(1) as f64 * 1_000.0,
                overflow: dropped as f64 / sent.max(1) as f64,
            });
        }
        outcomes
    }
}

const MBIT: f64 = 125_000.0;

fn steady(rate: f64, loss_percent: f64) -> Phase {
    Phase { seconds: 12.0, rate: rate * MBIT, loss_percent, offered: f64::INFINITY, restart: false }
}

/// A path of `round_trip` milliseconds whose queue holds `queue_ms` of traffic.
fn link(round_trip: u64, queue_ms: f64, ack_every: usize) -> Link {
    Link {
        round_trip: Duration::from_millis(round_trip),
        queue_seconds: queue_ms / 1_000.0,
        settle: 2.0,
        ack_every,
    }
}

#[test]
fn model_based_controllers_follow_a_path_that_becomes_slower() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for queue_ms in [100.0, 4.0] {
            let phases = [steady(50.0, 0.0), steady(5.0, 0.0), steady(50.0, 0.0)];
            let outcomes = link(40, queue_ms, 8).run(algorithm, &phases);
            let slow = outcomes[1];
            assert!(slow.used > 0.95, "{algorithm:?}, {queue_ms} ms queue: {slow:?}");
            assert!(slow.overflow < 0.05, "{algorithm:?}, {queue_ms} ms queue: {slow:?}");
            assert!(slow.queue_ms < 20.0, "{algorithm:?}, {queue_ms} ms queue: {slow:?}");
            assert!(outcomes[2].used > 0.7, "{algorithm:?}, {queue_ms} ms queue: {outcomes:?}");
        }
    }
}

#[test]
fn bbr3_keeps_its_rate_under_random_loss() {
    for ack_every in [2, 8] {
        for (loss, least) in [(0.0, 0.97), (5.0, 0.97), (20.0, 0.97), (30.0, 0.97), (40.0, 0.9)] {
            let outcome = link(40, 100.0, ack_every).run(Algorithm::Bbr3, &[steady(20.0, loss)])[0];
            assert!(outcome.used > least, "{loss}% loss, ACK every {ack_every}: {outcome:?}");
            assert!(outcome.queue_ms < 10.0, "{loss}% loss, ACK every {ack_every}: {outcome:?}");
        }
    }
}

/// The restarted window was smaller than the packets per ACK. Every round then waited for the
/// delay timer of the receiver, and the measured rate confirmed the small window.
#[test]
fn bbr3_recovers_its_rate_after_persistent_congestion() {
    for ack_every in [2, 8] {
        for round_trip in [2, 10, 40] {
            for loss in [0.0, 10.0, 30.0] {
                let quiet = Phase { offered: 4_000.0, restart: true, ..steady(20.0, loss) };
                let phases = [steady(20.0, loss), quiet, steady(20.0, loss)];
                let busy = link(round_trip, 100.0, ack_every).run(Algorithm::Bbr3, &phases)[2];
                assert!(
                    busy.used > 0.95,
                    "{round_trip} ms, {loss}% loss, ACK every {ack_every}: {busy:?}"
                );
            }
        }
    }
}

/// A quiet application says nothing about the path, so the known bandwidth has to stay.
#[test]
fn model_based_controllers_keep_the_bandwidth_through_a_quiet_phase() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for ack_every in [2, 8] {
            for round_trip in [2, 10, 40] {
                let quiet = Phase { offered: 4_000.0, ..steady(20.0, 0.0) };
                let phases = [steady(20.0, 0.0), quiet, steady(20.0, 0.0)];
                let busy = link(round_trip, 100.0, ack_every).run(algorithm, &phases)[2];
                assert!(
                    busy.used > 0.95,
                    "{algorithm:?}, {round_trip} ms, ACK every {ack_every}: {busy:?}"
                );
            }
        }
    }
}
