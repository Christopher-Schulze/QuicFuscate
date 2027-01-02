//! How fast a path delivers, measured over the flight of a packet (draft-ietf-ccwg-bbr, delivery rate sampling).
//!
//! A packet remembers what had passed when it was sent. Its acknowledgement then tells how much passed meanwhile, so
//! every sample spans a round trip and begins and ends with an acknowledgement. Measured from one acknowledgement to the
//! next, a clump of them looks like bandwidth that does not exist.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
struct Departure {
    number: u64,
    at: Instant,
    /// When the flight that this packet belongs to began.
    flight_began: Instant,
    /// What had passed by then, and when the last answer came. None came yet for a flight that began from rest: it measures
    /// the window of the sender and not the path.
    passed: u64,
    answered_at: Option<Instant>,
}

/// Most packets that are remembered. A flight of 90 MB has as many.
const DEPARTURES_MAX: usize = 1 << 16;

/// Fewest packets in a flight that measures the path. Fewer fill at most two acknowledgements, and the receiver holds
/// the second one back.
const FLIGHT_PACKETS: usize = 2 * super::ACK_ROOM_PACKETS + 1;

/// Limits what a controller measures between two acknowledgements to what whole flights confirm.
#[derive(Debug)]
pub(crate) struct FlightLimit {
    flights: DeliveryRate,
    /// The fastest flight since the last measurement. The first acknowledgement of a clump lacks the rest of it, the last
    /// one has all.
    fastest: Option<u64>,
}

impl FlightLimit {
    pub(crate) fn new(now: Instant) -> Self {
        Self { flights: DeliveryRate::new(now), fastest: None }
    }

    pub(crate) fn on_sent(&mut self, number: u64, is_first: bool, now: Instant) {
        self.flights.on_sent(number, is_first, now);
    }

    pub(crate) fn on_lost(&mut self, bytes: usize) {
        self.flights.on_lost(bytes);
    }

    pub(crate) fn on_acked(
        &mut self,
        newest: u64,
        bytes: usize,
        min_rtt: Duration,
        mss: usize,
        now: Instant,
    ) {
        let flight = self.flights.on_acked(newest, bytes, min_rtt, FLIGHT_PACKETS * mss, now);
        self.fastest = self.fastest.max(flight);
    }

    /// A short measurement takes a clump of acknowledgements for bandwidth. No flight was that fast. The little more covers
    /// what a fast path hides between two readings of the clock, and `loss`, for a controller that does not make up for lost
    /// packets in another way.
    pub(crate) fn confirm(&mut self, rate: u64, loss: f64) -> u64 {
        let limit = |most: u64| (most as f64 * (1.0 + 1.0 / 32.0 + loss)) as u64;
        self.fastest.take().map_or(rate, |most| rate.min(limit(most)))
    }
}

#[derive(Debug)]
struct DeliveryRate {
    departures: VecDeque<Departure>,
    passed: u64,
    answered_at: Option<Instant>,
    flight_began: Instant,
}

impl DeliveryRate {
    fn new(now: Instant) -> Self {
        Self { departures: VecDeque::new(), passed: 0, answered_at: None, flight_began: now }
    }

    /// `is_first` if nothing else is on its way.
    fn on_sent(&mut self, number: u64, is_first: bool, now: Instant) {
        // Every packet number space counts on its own. Numbers that go back belong to another one.
        if is_first || self.departures.back().is_some_and(|last| last.number >= number) {
            self.departures.clear();
        }
        if is_first {
            (self.flight_began, self.answered_at) = (now, None);
        }
        if self.departures.len() == DEPARTURES_MAX {
            self.departures.pop_front();
        }
        self.departures.push_back(Departure {
            number,
            at: now,
            flight_began: self.flight_began,
            passed: self.passed,
            answered_at: self.answered_at,
        });
    }

    /// A lost packet went through the path as well, unless it found no room, and then the limit is only too generous.
    fn on_lost(&mut self, bytes: usize) {
        self.passed += bytes as u64;
    }

    /// Bytes per second over the flight of `newest`, the last packet that this acknowledgement is the first to name.
    fn on_acked(
        &mut self,
        newest: u64,
        bytes: usize,
        min_rtt: Duration,
        least_bytes: usize,
        now: Instant,
    ) -> Option<u64> {
        self.passed += bytes as u64;
        self.answered_at = Some(now);
        let index = self.departures.partition_point(|sent| sent.number < newest);
        let sent = self.departures.get(index).copied().filter(|sent| sent.number == newest)?;
        // Older ones may still be acknowledged late, but tell less than this one did.
        self.departures.drain(..=index);
        self.flight_began = sent.at;
        let sending = sent.at.saturating_duration_since(sent.flight_began);
        let arriving = now.saturating_duration_since(sent.answered_at?);
        let span = sending.max(arriving);
        // Shorter than any round trip: an acknowledgement of a packet that was called lost.
        if span.is_zero() || span < min_rtt {
            return None;
        }
        let bytes = self.passed - sent.passed;
        // A handful of packets waits for the delay timer of the receiver and measures that.
        (bytes >= least_bytes as u64).then(|| (bytes as f64 / span.as_secs_f64()) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUND_TRIP: Duration = Duration::from_millis(20);

    /// Sends a packet of 1000 bytes per millisecond, answers each 20 ms later and returns every measurement.
    fn measure(rate: &mut DeliveryRate, start: Instant, clump: u32, least: usize) -> Vec<u64> {
        let mut measured = Vec::new();
        let (mut answered, at) = (0u32, |ms: u32| start + Duration::from_millis(ms.into()));
        for ms in 0..200 {
            if ms >= 20 && ms % clump == 0 {
                let newest = ms - 20;
                let bytes = (newest + 1 - answered) as usize * 1_000;
                answered = newest + 1;
                measured.extend(rate.on_acked(newest.into(), bytes, ROUND_TRIP, least, at(ms)));
            }
            rate.on_sent(ms.into(), ms == 0, at(ms));
        }
        measured
    }

    #[test]
    fn clumped_answers_measure_the_same_as_single_ones() {
        let start = Instant::now();
        for clump in [1, 2, 5, 10] {
            let measured = measure(&mut DeliveryRate::new(start), start, clump, 1);
            assert!(measured.len() > 10);
            // One megabyte per second. A flight of 20 ms can begin and end inside of a clump.
            assert!(
                measured.iter().all(|rate| (600_000..=1_000_000).contains(rate)),
                "{measured:?}"
            );
            assert!(measured.iter().max() == Some(&1_000_000), "{measured:?}");
        }
        assert!(measure(&mut DeliveryRate::new(start), start, 1, 50_000).is_empty(), "too few");
    }

    #[test]
    fn a_flight_from_rest_or_with_a_lost_packet_sets_no_lower_limit() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut rate = DeliveryRate::new(start);
        rate.on_sent(0, true, at(0));
        assert_eq!(rate.on_acked(0, 1_000, ROUND_TRIP, 1, at(20)), None, "only the window");
        for number in 1..=4 {
            rate.on_sent(number, number == 1, at(20));
        }
        assert_eq!(rate.on_acked(1, 1_000, ROUND_TRIP, 1, at(40)), None);
        rate.on_sent(5, false, at(40));
        rate.on_lost(3_000);
        // 3000 lost and 1000 acknowledged bytes went through the path within 20 ms.
        assert_eq!(rate.on_acked(5, 1_000, ROUND_TRIP, 1, at(60)), Some(200_000));
        // An unknown number only counts.
        assert_eq!(rate.on_acked(99, 1_000, ROUND_TRIP, 1, at(61)), None);
    }

    #[test]
    fn packets_of_another_number_space_are_not_mixed_up() {
        let start = Instant::now();
        let mut rate = DeliveryRate::new(start);
        for number in [7, 8, 0, 1] {
            rate.on_sent(number, number == 7, start);
        }
        assert_eq!(rate.departures.iter().map(|sent| sent.number).collect::<Vec<_>>(), [0, 1]);
    }
}
