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
    /// The data comes from a TCP connection inside the tunnel. Its window starts at ten packets
    /// and grows by one with every packet that is acknowledged end to end.
    inner_tcp: bool,
    /// Added to the round trip of the link, as after a change of the route.
    detour: Duration,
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
    /// Congestion window at the end.
    window: usize,
}

struct Link {
    round_trip: Duration,
    /// Queue size in seconds of the bottleneck rate.
    queue_seconds: f64,
    settle: f64,
    /// Packets per acknowledgement.
    ack_every: usize,
    /// The sender only looks for acknowledgements this often, so they come in clumps.
    clump: Duration,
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
            create_with_snapshot_and_clock(algorithm, 10 * PACKET, PACKET, &environment, &clock);
        let mut random = 0x1234_5678u64;
        let mut lossy = move |percent: f64| {
            random = random.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut value = random;
            value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((value ^ (value >> 31)) % 100_000) as f64 / 1_000.0 < percent
        };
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
        let mut next_look = start;
        let mut acks: VecDeque<(Instant, Duration, Vec<u64>)> = VecDeque::new();
        let mut last_arrival = start;
        let mut min_rtt = Duration::MAX;
        let (mut smoothed, mut variance): (Option<Duration>, Duration) = (None, Duration::ZERO);
        let mut inner_acks: VecDeque<Instant> = VecDeque::new();
        let mut outcomes = Vec::new();
        let tick = Duration::from_micros(50);
        for phase in phases {
            let phase_start = now;
            backlog = 0.0;
            let half = (self.round_trip + phase.detour) / 2;
            inner_acks.clear();
            let (mut inner_window, mut inner_flight) = (10usize, 0usize);
            if phase.restart {
                cc.on_persistent_congestion(2 * PACKET);
            }
            let end = now + Duration::from_secs_f64(phase.seconds);
            let measured_from = now + Duration::from_secs_f64(self.settle);
            let (mut delivered, mut sent, mut dropped, mut queued) = (0usize, 0u64, 0u64, 0.0);
            while now < end {
                now += tick;
                let measured = now >= measured_from;
                if phase.inner_tcp {
                    while inner_acks.front().is_some_and(|at| *at <= now) {
                        inner_acks.pop_front();
                        inner_window += 1;
                        inner_flight = inner_flight.saturating_sub(1);
                    }
                    backlog += (inner_window.saturating_sub(inner_flight) * PACKET) as f64;
                    inner_flight = inner_flight.max(inner_window);
                } else {
                    backlog = (backlog + phase.offered * tick.as_secs_f64()).min(4.0e6);
                }
                while arrivals.front().is_some_and(|(at, _)| *at <= now) {
                    let (at, id) = arrivals.pop_front().expect("arrival");
                    delivered += usize::from(measured) * PACKET;
                    waiting.push(id);
                    inner_acks.push_back(at + half);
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
                let looks = self.clump.is_zero() || now >= next_look;
                if looks {
                    next_look = now + self.clump;
                }
                while looks && acks.front().is_some_and(|(at, ..)| *at <= now) {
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
                    let newest = ids.iter().copied().filter(|id| flying.contains_key(id)).max();
                    let acked = ids.iter().filter(|id| flying.remove(id).is_some()).count();
                    if let Some(newest) = newest {
                        cc.on_ack_of(newest, acked * PACKET, now);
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
                window: cc.cwnd(),
            });
        }
        outcomes
    }
}

const MBIT: f64 = 125_000.0;

fn steady(rate: f64, loss_percent: f64) -> Phase {
    Phase {
        seconds: 12.0,
        rate: rate * MBIT,
        loss_percent,
        offered: f64::INFINITY,
        restart: false,
        inner_tcp: false,
        detour: Duration::ZERO,
    }
}

/// A path of `round_trip` milliseconds whose queue holds `queue_ms` of traffic.
fn link(round_trip: u64, queue_ms: f64, ack_every: usize) -> Link {
    Link {
        round_trip: Duration::from_millis(round_trip),
        queue_seconds: queue_ms / 1_000.0,
        settle: 2.0,
        ack_every,
        clump: Duration::ZERO,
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
        for (loss, least) in [(0.0, 0.97), (5.0, 0.97), (20.0, 0.94), (30.0, 0.8), (40.0, 0.5)] {
            let outcome = link(40, 100.0, ack_every).run(Algorithm::Bbr3, &[steady(20.0, loss)])[0];
            assert!(outcome.used > least, "{loss}% loss, ACK every {ack_every}: {outcome:?}");
            assert!(outcome.queue_ms < 10.0, "{loss}% loss, ACK every {ack_every}: {outcome:?}");
        }
    }
}

/// The restarted window was smaller than the packets per ACK. Every round then waited for the
/// delay timer of the receiver, and the measured rate confirmed the small window.
#[test]
fn model_based_controllers_recover_their_rate_after_persistent_congestion() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for ack_every in [2, 8] {
            for round_trip in [2, 10, 40] {
                for loss in [0.0, 10.0, 30.0] {
                    // BBR2 lowers its window for every lost packet, so heavy loss is no case for it.
                    if loss > 20.0 && algorithm == Algorithm::Bbr2 {
                        continue;
                    }
                    let least = match algorithm {
                        Algorithm::Bbr2 => 0.9,
                        _ if loss > 20.0 => 0.8,
                        _ => 0.95,
                    };
                    let quiet = Phase { offered: 4_000.0, restart: true, ..steady(20.0, loss) };
                    let phases = [steady(20.0, loss), quiet, steady(20.0, loss)];
                    let busy = link(round_trip, 100.0, ack_every).run(algorithm, &phases)[2];
                    assert!(
                    busy.used > least,
                    "{algorithm:?}, {round_trip} ms, {loss}% loss, ACK every {ack_every}: {busy:?}"
                );
                }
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

/// BBR2 counted only the cycles that follow a probe, so it never probed at all. It grew by
/// measuring errors alone, and not even by those when ACKs came in step with its bursts. Its
/// window had no limit and passed 70 MB. This path holds 100 KB.
#[test]
fn model_based_controllers_find_free_bandwidth_with_every_ack_cadence() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for ack_every in 1..=8 {
            for loss in [0.0, 1.0] {
                let outcome = link(40, 100.0, ack_every).run(algorithm, &[steady(20.0, loss)])[0];
                assert!(
                    outcome.used > 0.9 && outcome.queue_ms < 20.0 && outcome.window < 300_000,
                    "{algorithm:?}, {loss}% loss, ACK every {ack_every}: {outcome:?}"
                );
            }
        }
    }
}

/// A longer route kept the window of BBR3 at its floor until the old minimum RTT expired after
/// ten seconds. With 100 ms more that was 14% of the path.
#[test]
fn model_based_controllers_adapt_to_a_longer_route() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for ack_every in [2, 8] {
            for round_trip in [1, 5, 20] {
                for detour in [20, 40, 100] {
                    let detour = Duration::from_millis(detour);
                    let after = Phase { seconds: 6.0, detour, ..steady(20.0, 0.0) };
                    let outcome = link(round_trip, 100.0, ack_every)
                        .run(algorithm, &[steady(20.0, 0.0), after])[1];
                    assert!(
                        outcome.used > 0.9 && outcome.queue_ms < 40.0,
                        "{algorithm:?}, {round_trip} ms and {detour:?} more, ACK every {ack_every}: {outcome:?}"
                    );
                }
            }
        }
    }
}

/// The few packets of the login ended Startup, and the rate stayed at that trickle: 1% of the
/// path with BBR2 and 10% with BBR3 when the first real transfer came.
#[test]
fn the_first_transfer_after_the_login_finds_the_bandwidth() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for ack_every in [2, 8] {
            for detour in [0, 20, 40] {
                let detour = Duration::from_millis(detour);
                let login = Phase { seconds: 1.0, offered: 20_000.0, ..steady(20.0, 0.0) };
                let transfer = Phase { seconds: 4.0, detour, inner_tcp: true, ..steady(20.0, 0.0) };
                let link = Link { settle: 0.0, ..link(1, 100.0, ack_every) };
                let outcome = link.run(algorithm, &[login, transfer])[1];
                assert!(
                    outcome.used > 0.8,
                    "{algorithm:?}, {detour:?} more, ACK every {ack_every}: {outcome:?}"
                );
            }
        }
    }
}

/// BBR2 kept its old samples, so the first ACK brought the full window back.
#[test]
fn persistent_congestion_starts_every_controller_from_a_small_window() {
    let environment = EnvSnapshot::from_pairs([]);
    let clock = ProtocolClock::default();
    let rtt = Duration::from_millis(20);
    for algorithm in [Algorithm::Reno, Algorithm::Cubic, Algorithm::Bbr2, Algorithm::Bbr3] {
        let mut cc =
            create_with_snapshot_and_clock(algorithm, 10 * PACKET, PACKET, &environment, &clock);
        let mut now = clock.now();
        let mut round = |cc: &mut CcImpl, packets: usize| {
            for number in 0..packets {
                cc.on_packet_sent(number as u64, PACKET, now);
            }
            now += rtt;
            cc.update_rtt_at(rtt, now);
            cc.on_ack(packets * PACKET, now);
        };
        for _ in 0..20 {
            round(&mut cc, 100);
        }
        cc.on_persistent_congestion(2 * PACKET);
        round(&mut cc, 2);
        assert!(cc.cwnd() <= 8 * PACKET, "{algorithm:?}: {} bytes", cc.cwnd());
    }
}

/// The minimum RTT that a controller knows expires. BBR3 replaced it by a value from a full queue
/// and never emptied that queue to look again, so it grew to 0.9 s within 48 s. BBR2 looked so often
/// and with so small a window that a sixth of the link stayed unused.
#[test]
fn model_based_controllers_keep_a_long_transfer_from_building_a_queue() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for (rate, round_trip) in [(50.0, 20), (50.0, 40), (10.0, 20), (200.0, 10)] {
            for clump in [0, 2, 5, 10] {
                let clump = Duration::from_millis(clump);
                let path = Link { clump, ..link(round_trip, 1_000.0, 8) };
                // Longer than several filter windows.
                let phases = [Phase { seconds: 6.0, ..steady(rate, 0.0) }; 8];
                let outcomes = path.run(algorithm, &phases);
                // Two bandwidth-delay products in flight are one round trip of queue. The window adds
                // room for one ACK and its boost, and clumped ACKs are late by their interval.
                let room = 13.0 * PACKET as f64 / (rate * MBIT) * 1_000.0;
                let most = round_trip as f64 + room + 5.0 * clump.as_secs_f64() * 1_000.0 + 2.0;
                for outcome in &outcomes {
                    let place = format!(
                        "{algorithm:?}, {rate} Mbit/s, {round_trip} ms, clumps of {clump:?}"
                    );
                    assert!(outcome.queue_ms < most, "{place}: {outcomes:#?}");
                    assert!(outcome.used > 0.93, "{place}: {outcomes:#?}");
                }
            }
        }
    }
}
/// Every probe left a part of its data in the queue. Now the draining phase ends when it is empty.
#[test]
fn model_based_controllers_drain_what_their_probes_leave_behind() {
    // BBR2 remembers the bandwidth of ten rounds, so it notices the slower path later.
    for (algorithm, settled, most) in [(Algorithm::Bbr2, 4, 20.0), (Algorithm::Bbr3, 2, 10.0)] {
        for (rate, round_trip) in [(50.0, 20), (50.0, 40), (200.0, 10)] {
            for clump in [0, 2, 5] {
                let path = Link {
                    clump: Duration::from_millis(clump),
                    settle: 0.0,
                    ..link(round_trip, 3_000.0, 8)
                };
                // The path was faster before, so the queue starts full.
                let mut phases = vec![steady(230.0, 0.0)];
                phases.extend([Phase { seconds: 2.0, ..steady(rate, 0.0) }; 6]);
                for outcome in &path.run(algorithm, &phases)[settled..] {
                    let place = format!(
                        "{algorithm:?}, {rate} Mbit/s, {round_trip} ms, clumps of {clump} ms"
                    );
                    assert!(outcome.queue_ms < most, "{place}: {outcome:?}");
                    assert!(outcome.used > 0.95, "{place}: {outcome:?}");
                }
            }
        }
    }
}

/// Measured from one acknowledgement to the next, a clump of them looked like bandwidth. On slow links with a timer of
/// 10 ms that kept a queue of 30 to 75 ms.
#[test]
fn model_based_controllers_take_no_clump_of_acknowledgements_for_bandwidth() {
    for (algorithm, limits) in
        [(Algorithm::Bbr2, [55.0, 42.0, 35.0, 36.0]), (Algorithm::Bbr3, [55.0, 40.0, 35.0, 24.0])]
    {
        for ((rate, round_trip), most) in
            [(2.0, 20), (5.0, 20), (10.0, 20), (20.0, 40)].into_iter().zip(limits)
        {
            let path = Link { clump: Duration::from_millis(10), ..link(round_trip, 1_000.0, 8) };
            let outcome = path.run(algorithm, &[steady(rate, 0.0)])[0];
            let place = format!("{algorithm:?}, {rate} Mbit/s, {round_trip} ms");
            assert!(outcome.queue_ms < most, "{place}: {outcome:?}");
            assert!(outcome.used > 0.97, "{place}: {outcome:?}");
        }
    }
}

/// The controllers assumed a round trip of 100 ms and only took over shorter ones. A server twice as far away got half
/// the window it needed, so the rate never grew: 2% of this link for the first ten seconds.
#[test]
fn model_based_controllers_reach_a_far_server_at_full_rate() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for (rate, round_trip, half_seconds) in [(100.0, 100, 2), (50.0, 150, 3), (200.0, 200, 5)] {
            let phases = [Phase { seconds: 0.5, ..steady(rate, 0.0) }; 10];
            let outcomes =
                Link { settle: 0.0, ..link(round_trip, 100.0, 4) }.run(algorithm, &phases);
            let place = format!("{algorithm:?}, {rate} Mbit/s, {round_trip} ms");
            for outcome in &outcomes[half_seconds..] {
                assert!(outcome.used > 0.85, "{place}: {outcomes:#?}");
            }
            let overflowing = outcomes.iter().filter(|outcome| outcome.overflow > 0.05).count();
            assert!(overflowing <= 2, "{place} stayed in Startup: {outcomes:#?}");
        }
    }
}

#[test]
fn every_controller_says_when_it_has_found_the_bandwidth() {
    for algorithm in [Algorithm::Reno, Algorithm::Cubic, Algorithm::Bbr2, Algorithm::Bbr3] {
        let clock = ProtocolClock::default();
        let env = EnvSnapshot::from_pairs([]);
        let mut cc = create_with_snapshot_and_clock(algorithm, 10 * PACKET, PACKET, &env, &clock);
        assert!(cc.seeks_bandwidth(), "{algorithm:?} at the start");
        // 100 packets per round trip of 20 ms, however large the window is, and a loss in every tenth.
        let mut now = clock.now();
        for round in 0..100u64 {
            for n in 0..100 {
                cc.on_packet_sent(round * 100 + n, PACKET, now + Duration::from_micros(n * 200));
            }
            now += Duration::from_millis(20);
            cc.update_rtt_at(Duration::from_millis(20), now);
            if round % 10 == 9 {
                cc.on_loss_packet(round * 100, PACKET, now);
            }
            for n in 0..25 {
                let at = now + Duration::from_micros(n * 800);
                cc.on_ack_of(round * 100 + n * 4 + 3, 4 * PACKET, at);
            }
        }
        assert!(!cc.seeks_bandwidth(), "{algorithm:?} on a path that is full");
    }
}

/// BBR2 ended Startup with the first lost packets, and what the path lost hid the bandwidth that its probes found. It kept
/// 9% of a link with 100 ms and 30% loss, and 18% of one with 200 ms and 1%.
#[test]
fn model_based_controllers_use_a_path_that_loses_packets_at_random() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for (rate, round_trip) in [(20.0, 20), (20.0, 100), (100.0, 40), (50.0, 200)] {
            for (loss, least) in [(1.0, 0.94), (5.0, 0.92), (10.0, 0.87), (20.0, 0.78)] {
                let outcome = link(round_trip, 100.0, 4).run(algorithm, &[steady(rate, loss)])[0];
                let place = format!("{algorithm:?}, {rate} Mbit/s, {round_trip} ms, {loss}% loss");
                assert!(outcome.used > least, "{place}: {outcome:?}");
                assert!(outcome.queue_ms < 20.0, "{place}: {outcome:?}");
            }
        }
    }
}

/// A queue for 2 to 10 ms overflows before the round trip shows it. Its loss has to end Startup, and the probes must not
/// take it for the loss of the path.
#[test]
fn model_based_controllers_notice_the_overflow_of_a_short_queue() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for (rate, round_trip, most_at_start) in
            [(20.0, 20, 0.16), (100.0, 40, 0.14), (20.0, 100, 0.37)]
        {
            for room_ms in [2.0, 5.0, 10.0] {
                let start = Phase { seconds: 1.0, ..steady(rate, 0.0) };
                let later = Phase { seconds: 15.0, ..steady(rate, 0.0) };
                let path = Link { settle: 0.0, ..link(round_trip, room_ms, 4) };
                let outcomes = path.run(algorithm, &[start, later]);
                let place = format!("{algorithm:?}, {rate} Mbit/s, {round_trip} ms, {room_ms} ms");
                assert!(outcomes[0].overflow < most_at_start, "{place}: {outcomes:#?}");
                assert!(outcomes[1].overflow < 0.04, "{place}: {outcomes:#?}");
                assert!(outcomes[1].used > 0.93, "{place}: {outcomes:#?}");
            }
        }
    }
}

/// The losses of an outage once counted for the search that follows it and ended it with the first round. BBR2 then stayed
/// below 1% of the path.
#[test]
fn model_based_controllers_return_to_full_speed_after_an_outage() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for (rate, round_trip, seconds) in [(20.0, 40, 1.0), (100.0, 40, 1.0), (50.0, 150, 3.0)] {
            let before = Phase { seconds: 5.0, ..steady(rate, 0.0) };
            let outage = Phase { seconds: 3.0, ..steady(rate, 100.0) };
            let search = Phase { seconds, restart: true, ..steady(rate, 0.0) };
            let after = Phase { seconds: 2.0, ..steady(rate, 0.0) };
            let path = Link { settle: 0.0, ..link(round_trip, 100.0, 4) };
            let outcomes = path.run(algorithm, &[before, outage, search, after]);
            let place = format!("{algorithm:?}, {rate} Mbit/s, {round_trip} ms");
            assert!(outcomes[3].used > 0.9, "{place}: {outcomes:#?}");
        }
    }
}

/// A device that changes from one network to another has no connection for a moment and a longer way afterwards. The round
/// trip from before then halved the window: 10 to 50% of the path for many seconds.
#[test]
fn model_based_controllers_use_a_longer_path_after_an_outage() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for detour in [20, 50, 100] {
            let detour = Duration::from_millis(detour);
            let before = Phase { seconds: 5.0, ..steady(20.0, 0.0) };
            let outage = Phase { seconds: 4.0, ..steady(20.0, 100.0) };
            let search = Phase { seconds: 2.0, restart: true, detour, ..steady(20.0, 0.0) };
            let after = Phase { seconds: 2.0, detour, ..steady(20.0, 0.0) };
            let path = Link { settle: 0.0, ..link(50, 100.0, 4) };
            let outcome = path.run(algorithm, &[before, outage, search, after])[3];
            assert!(outcome.used > 0.9, "{algorithm:?}, {detour:?} more: {outcome:?}");
        }
    }
}

/// A radio link holds acknowledgements back and delivers them together. The window only reached for two round trips, so the
/// sender stood still until the next clump: 5% of 400 Mbit/s with 20 ms. Slow links must not get a longer queue for that.
#[test]
fn model_based_controllers_keep_sending_between_clumps_of_acknowledgements() {
    for algorithm in [Algorithm::Bbr2, Algorithm::Bbr3] {
        for (rate, round_trip, clump, most_queued) in [
            (50.0, 20, 20, 5.0),
            (50.0, 20, 40, 5.0),
            (100.0, 10, 20, 5.0),
            (200.0, 10, 20, 5.0),
            (400.0, 10, 20, 5.0),
            (400.0, 10, 40, 5.0),
            (5.0, 20, 10, 42.0),
            (20.0, 40, 20, 20.0),
        ] {
            let path = Link { clump: Duration::from_millis(clump), ..link(round_trip, 200.0, 8) };
            let outcome = path.run(algorithm, &[steady(rate, 0.0)])[0];
            let place =
                format!("{algorithm:?}, {rate} Mbit/s, {round_trip} ms, clumps of {clump} ms");
            assert!(outcome.used > 0.88, "{place}: {outcome:?}");
            assert!(outcome.queue_ms < most_queued, "{place}: {outcome:?}");
        }
    }
}
