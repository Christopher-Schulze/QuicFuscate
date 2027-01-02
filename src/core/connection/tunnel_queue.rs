//! Queue for the IP packets of a tunnel that wait for the congestion window: FQ-CoDel, RFC 8290.
//!
//! The congestion controller of the tunnel keeps the queues of the network short, so packets wait
//! here instead. In a single queue a download would delay everything else by its whole backlog.
//! Every connection inside of the tunnel gets a queue of its own. One that sends little is served
//! first, and one whose packets keep waiting is told to slow down: with a congestion mark if it
//! understands them, else by a dropped packet.

use std::collections::VecDeque;
use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, Instant};

/// Shortest time that a queue may stand before its sender hears about it. A sender needs about a round trip to react, so a
/// longer one takes its place.
const SHORTEST_INTERVAL: Duration = Duration::from_millis(100);
/// Beyond this a queue would stand for too long if the round trip was measured wrong.
const LONGEST_INTERVAL: Duration = Duration::from_millis(500);
/// Part of the interval that packets may wait without standing, from RFC 8289, section 4.4.
const TARGET_SHARE: u32 = 20;
/// Bytes that a queue sends before the next one has its turn.
const QUANTUM: i64 = 1514;
/// Less than a packet of waiting data is no standing queue, however slow the link is.
const SMALLEST_BACKLOG: usize = 1514;
const FLOWS: usize = 256;
/// Buffers that are kept for reuse.
const SPARE_BUFFERS: usize = 64;

struct Waiting {
    since: Instant,
    packet: Vec<u8>,
}

/// CoDel, RFC 8289, section 5.
#[derive(Default)]
struct Control {
    first_above: Option<Instant>,
    dropping: bool,
    next: Option<Instant>,
    count: u32,
    last_count: u32,
}

impl Control {
    /// Whether the packet that waited since `since` belongs to a queue that has stood too long.
    fn stands(&mut self, since: Instant, backlog: usize, interval: Duration, now: Instant) -> bool {
        if now.saturating_duration_since(since) < interval / TARGET_SHARE
            || backlog <= SMALLEST_BACKLOG
        {
            self.first_above = None;
            return false;
        }
        match self.first_above {
            Some(deadline) => now >= deadline,
            None => {
                self.first_above = Some(now + interval);
                false
            }
        }
    }

    /// The signals come faster the longer the queue stands.
    fn after(&self, last: Instant, interval: Duration) -> Instant {
        last + interval.div_f64(f64::from(self.count.max(1)).sqrt())
    }

    /// Whether the sender of this packet should hear about congestion.
    fn signals(
        &mut self,
        since: Instant,
        backlog: usize,
        interval: Duration,
        now: Instant,
    ) -> bool {
        let stands = self.stands(since, backlog, interval, now);
        if !self.dropping {
            if !stands {
                return false;
            }
            // A queue that stands again soon continues where it left off.
            let recent =
                self.next.is_some_and(|next| now.saturating_duration_since(next) < interval * 16);
            let known = self.count.saturating_sub(self.last_count);
            self.count = if recent && known > 1 { known } else { 1 };
            self.last_count = self.count;
            self.dropping = true;
            self.next = Some(self.after(now, interval));
            return true;
        }
        if !stands {
            self.dropping = false;
            return false;
        }
        let Some(next) = self.next.filter(|next| now >= *next) else { return false };
        self.count = self.count.saturating_add(1);
        self.next = Some(self.after(next, interval));
        true
    }
}

#[derive(Default)]
struct Flow {
    waiting: VecDeque<Waiting>,
    bytes: usize,
    credit: i64,
    listed: bool,
    control: Control,
}

/// What happened to packets since the last look.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Signals {
    pub marked: u64,
    pub dropped: u64,
}

pub(crate) struct TunnelQueue {
    /// Allocated with the first packet that has to wait.
    flows: Vec<Flow>,
    fresh: VecDeque<usize>,
    served: VecDeque<usize>,
    packets: usize,
    spare: Vec<Vec<u8>>,
    /// Secret of this queue, so nobody can choose addresses that share a flow.
    hasher: RandomState,
    signals: Signals,
    /// Time that the senders get to react.
    interval: Duration,
}

impl Default for TunnelQueue {
    fn default() -> Self {
        Self {
            flows: Vec::new(),
            fresh: VecDeque::new(),
            served: VecDeque::new(),
            packets: 0,
            spare: Vec::new(),
            hasher: RandomState::new(),
            signals: Signals::default(),
            interval: SHORTEST_INTERVAL,
        }
    }
}

impl TunnelQueue {
    /// Tells the round trip of the tunnel. No connection inside of it has a shorter one. There is none yet while the tunnel
    /// itself looks for its bandwidth: what waits then says nothing about the path, only that both grow at the same time.
    pub(crate) fn set_round_trip(&mut self, round_trip: Option<Duration>) {
        self.interval =
            round_trip.unwrap_or(LONGEST_INTERVAL).clamp(SHORTEST_INTERVAL, LONGEST_INTERVAL);
    }

    pub(crate) fn len(&self) -> usize {
        self.packets
    }

    /// Lets `packet` wait. A full queue makes room by dropping from its longest flow.
    pub(crate) fn push(&mut self, packet: &[u8], limit: usize, now: Instant) {
        if self.flows.is_empty() {
            self.flows.resize_with(FLOWS, Flow::default);
        }
        while self.packets >= limit.max(1) {
            self.drop_from_longest();
        }
        let index = self.place_of(packet);
        let mut buffer = self.spare.pop().unwrap_or_default();
        buffer.extend_from_slice(packet);
        let flow = &mut self.flows[index];
        flow.bytes += buffer.len();
        flow.waiting.push_back(Waiting { since: now, packet: buffer });
        if !flow.listed {
            flow.listed = true;
            flow.credit = QUANTUM;
            self.fresh.push_back(index);
        }
        self.packets += 1;
    }

    fn place_of(&self, packet: &[u8]) -> usize {
        (self.hasher.hash_one(flow_key(packet)) % FLOWS as u64) as usize
    }

    /// The packet whose turn it is.
    pub(crate) fn pop(&mut self, now: Instant) -> Option<Vec<u8>> {
        loop {
            let from_fresh = !self.fresh.is_empty();
            let list = if from_fresh { &mut self.fresh } else { &mut self.served };
            let index = *list.front()?;
            if self.flows[index].credit <= 0 {
                self.flows[index].credit += QUANTUM;
                list.pop_front();
                self.served.push_back(index);
                continue;
            }
            if let Some(packet) = self.next_of(index, now) {
                self.flows[index].credit -= packet.len() as i64;
                return Some(packet);
            }
            let list = if from_fresh { &mut self.fresh } else { &mut self.served };
            list.pop_front();
            // An empty flow waits one round before it counts as new again. Otherwise it could
            // stay ahead of all others with one packet at a time.
            if from_fresh && !self.served.is_empty() {
                self.served.push_back(index);
            } else {
                self.flows[index].listed = false;
            }
        }
    }

    /// Takes the buffer of a packet that was sent.
    pub(crate) fn recycle(&mut self, mut buffer: Vec<u8>) {
        if self.spare.len() < SPARE_BUFFERS {
            buffer.clear();
            self.spare.push(buffer);
        }
    }

    /// Number of marked and dropped packets since the last call.
    pub(crate) fn take_signals(&mut self) -> Signals {
        std::mem::take(&mut self.signals)
    }

    fn next_of(&mut self, index: usize, now: Instant) -> Option<Vec<u8>> {
        loop {
            let flow = &mut self.flows[index];
            let backlog = flow.bytes;
            let Some(Waiting { since, mut packet }) = flow.waiting.pop_front() else {
                flow.control.first_above = None;
                flow.control.dropping = false;
                return None;
            };
            flow.bytes -= packet.len();
            self.packets -= 1;
            if !flow.control.signals(since, backlog, self.interval, now) {
                return Some(packet);
            }
            if mark_congestion(&mut packet) {
                self.signals.marked += 1;
                return Some(packet);
            }
            self.signals.dropped += 1;
            self.recycle(packet);
        }
    }

    fn drop_from_longest(&mut self) {
        let Some(flow) = self.flows.iter_mut().max_by_key(|flow| flow.bytes) else { return };
        if let Some(Waiting { packet, .. }) = flow.waiting.pop_front() {
            flow.bytes -= packet.len();
            self.packets -= 1;
            self.signals.dropped += 1;
            self.recycle(packet);
        }
    }
}

/// Addresses, protocol and ports. Fragments have no ports and share the flow of their addresses.
fn flow_key(packet: &[u8]) -> (&[u8], u8, &[u8]) {
    let (addresses, protocol, transport) = match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
            let start = usize::from(packet[0] & 0x0f) * 4;
            (&packet[12..20], packet[9], (!fragment).then_some(start))
        }
        Some(6) if packet.len() >= 40 => (&packet[8..40], packet[6], Some(40)),
        _ => return (&[], 0, &[]),
    };
    let ports = transport
        .filter(|_| matches!(protocol, 6 | 17))
        .and_then(|start| packet.get(start..start + 4))
        .unwrap_or(&[]);
    (addresses, protocol, ports)
}

/// Sets "congestion experienced" (RFC 3168) if the sender understands it.
fn mark_congestion(packet: &mut [u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 && packet[1] & 3 != 0 => {
            let (old, new) = (packet[1], packet[1] | 3);
            qf_stealth::fingerprint::update_ip_checksum_incremental(packet, old, new, 1);
            packet[1] = new;
            true
        }
        Some(6) if packet.len() >= 40 && packet[1] >> 4 & 3 != 0 => {
            packet[1] |= 3 << 4;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: usize = 1024;

    /// A UDP packet of one flow whose last bytes are its number.
    fn packet(flow: u8, number: u32, length: usize, ecn: u8) -> Vec<u8> {
        let mut packet = vec![0u8; length];
        packet[0] = 0x45;
        packet[1] = ecn;
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, flow]);
        packet[21] = flow;
        let mut sum = packet[..20]
            .chunks(2)
            .map(|word| u32::from(word[0]) << 8 | u32::from(word[1]))
            .sum::<u32>();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        packet[length - 4..].copy_from_slice(&number.to_be_bytes());
        packet
    }

    /// A queue in which the flows 1 and 2 do not share a place. One of 256 would put them together.
    fn queue_for_two() -> TunnelQueue {
        std::iter::repeat_with(TunnelQueue::default)
            .find(|queue| {
                queue.place_of(&packet(1, 0, 100, 0)) != queue.place_of(&packet(2, 0, 100, 0))
            })
            .expect("endless")
    }

    fn number(packet: &[u8]) -> u32 {
        u32::from_be_bytes(packet[packet.len() - 4..].try_into().unwrap())
    }

    fn header_is_valid(packet: &[u8]) -> bool {
        let sum: u32 =
            packet[..20].chunks(2).map(|word| u32::from(word[0]) << 8 | u32::from(word[1])).sum();
        (sum & 0xffff) + (sum >> 16) == 0xffff
    }

    #[test]
    fn a_short_burst_passes_untouched_and_in_order() {
        let now = Instant::now();
        let mut queue = TunnelQueue::default();
        assert!(queue.pop(now).is_none());
        for index in 0..100 {
            queue.push(&packet(1, index, 1400, 0), LIMIT, now);
        }
        assert_eq!(queue.len(), 100);
        for index in 0..100u32 {
            // The burst drains within 100 ms.
            let sent = queue.pop(now + Duration::from_micros(u64::from(index) * 900)).unwrap();
            assert_eq!(sent, packet(1, index, 1400, 0));
            queue.recycle(sent);
        }
        assert_eq!((queue.len(), queue.take_signals()), (0, Signals::default()));
    }

    #[test]
    fn a_quiet_flow_never_waits_behind_a_busy_one() {
        let now = Instant::now();
        let mut queue = queue_for_two();
        for index in 0..500 {
            queue.push(&packet(1, index, 1400, 0), LIMIT, now);
        }
        assert_eq!(number(&queue.pop(now).unwrap()), 0);
        for round in 0..20u32 {
            queue.push(&packet(2, 9_000 + round, 100, 0), LIMIT, now);
            let ahead = std::iter::from_fn(|| queue.pop(now))
                .take_while(|sent| number(sent) < 9_000)
                .count();
            assert!(ahead <= 2, "{ahead} packets of the download came first");
        }
    }

    #[test]
    fn busy_flows_share_by_bytes_not_by_packets() {
        let now = Instant::now();
        let mut queue = queue_for_two();
        for index in 0..400 {
            queue.push(&packet(1, index, 1400, 0), 4096, now);
            for part in 0..4 {
                queue.push(&packet(2, index * 4 + part, 350, 0), 4096, now);
            }
        }
        let mut bytes = [0usize; 3];
        for _ in 0..500 {
            let sent = queue.pop(now).unwrap();
            bytes[usize::from(sent[19])] += sent.len();
        }
        let share = bytes[1] as f64 / (bytes[1] + bytes[2]) as f64;
        assert!((0.45..=0.55).contains(&share), "{share}");
    }

    /// Fills a queue faster than it drains and returns the longest wait of the last second.
    fn overload(queue: &mut TunnelQueue, ecn: u8, react: bool) -> Duration {
        let start = Instant::now();
        let (mut sent, mut longest) = (0u32, Duration::ZERO);
        // The link carries one packet per 0.25 ms. The sender halves its window on a signal and
        // adds a packet per round trip of 20 ms, like a loss based controller.
        let mut window = 400.0f64;
        let mut flying: VecDeque<(Instant, bool)> = VecDeque::new();
        let mut entered = std::collections::HashMap::new();
        let mut last_cut = start;
        for step in 0..40_000u32 {
            let now = start + Duration::from_micros(u64::from(step) * 250);
            while flying.front().is_some_and(|(due, _)| *due <= now) {
                let (_, signalled) = flying.pop_front().unwrap();
                window += 1.0 / window;
                if react && signalled && now.duration_since(last_cut) > Duration::from_millis(20) {
                    window /= 2.0;
                    last_cut = now;
                }
            }
            while queue.len() + flying.len() < window as usize {
                entered.insert(sent, now);
                queue.push(&packet(1, sent, 1400, ecn), LIMIT, now);
                sent += 1;
            }
            let before = queue.take_signals();
            assert_eq!(before.marked * before.dropped, 0);
            if let Some(packet) = queue.pop(now) {
                let signals = queue.take_signals();
                let signalled = signals.dropped + signals.marked > 0;
                assert_eq!(packet[1] & 3 == 3, signals.marked > 0);
                assert!(header_is_valid(&packet));
                assert!(ecn == 0 || signals.dropped == 0, "a mark is enough");
                flying.push_back((now + Duration::from_millis(20), signalled));
                if step > 36_000 {
                    longest = longest.max(now.duration_since(entered[&number(&packet)]));
                }
            }
        }
        longest
    }

    #[test]
    fn a_standing_queue_dissolves_for_senders_with_and_without_marks() {
        for ecn in [0, 1, 2] {
            let wait = overload(&mut TunnelQueue::default(), ecn, true);
            assert!(wait < Duration::from_millis(25), "ecn {ecn}: {wait:?}");
        }
        // Proof that the simulated sender would fill the queue without a reaction.
        let ignored = overload(&mut TunnelQueue::default(), 2, false);
        assert!(ignored > Duration::from_millis(60), "{ignored:?}");
    }

    #[test]
    fn a_sender_hears_about_a_queue_only_after_it_could_react() {
        let ms = Duration::from_millis;
        let cases =
            [(Some(ms(20)), 100), (Some(ms(200)), 200), (Some(ms(9_000)), 500), (None, 500)];
        for (round_trip, patience) in cases {
            let start = Instant::now();
            let mut queue = TunnelQueue::default();
            queue.set_round_trip(round_trip);
            // Every packet waits for 50 ms, always with others behind it.
            let first = (0..600u32).find(|step| {
                let now = start + ms(u64::from(*step));
                queue.push(&packet(1, *step, 1400, 0), LIMIT, now);
                if *step >= 50 {
                    queue.pop(now).unwrap();
                }
                queue.take_signals().dropped > 0
            });
            let after = first.unwrap() - 50;
            assert!((patience..patience + 5).contains(&after), "{round_trip:?}: {after} ms");
        }
    }

    #[test]
    fn a_flood_only_costs_its_own_packets() {
        let now = Instant::now();
        let mut queue = queue_for_two();
        queue.push(&packet(2, 7, 100, 0), LIMIT, now);
        for index in 0..5_000 {
            queue.push(&packet(1, index, 1400, 0), LIMIT, now);
            assert!(queue.len() <= LIMIT);
        }
        assert_eq!(queue.take_signals().dropped, 5_001 - LIMIT as u64);
        let sent: Vec<_> = std::iter::from_fn(|| queue.pop(now)).collect();
        assert_eq!(sent.iter().filter(|packet| packet[19] == 2).count(), 1);
        let kept: Vec<_> =
            sent.iter().filter(|packet| packet[19] == 1).map(|packet| number(packet)).collect();
        assert!(kept.windows(2).all(|pair| pair[1] == pair[0] + 1), "the newest stay, in order");
        assert_eq!(kept.last(), Some(&4_999));
    }

    #[test]
    fn flows_are_told_apart_by_addresses_and_ports() {
        let base = packet(1, 0, 100, 0);
        let mut port = base.clone();
        port[21] = 9;
        assert_ne!(flow_key(&base), flow_key(&port));
        // Later fragments carry no ports, so all of them share one flow.
        let (mut first, mut later) = (base.clone(), port.clone());
        (first[6], later[7]) = (0x20, 5);
        assert_eq!(flow_key(&first), flow_key(&later));
        for odd in [&[][..], &[0x45; 10], &[0x60; 39], &[0x60; 41], &[0xff; 60]] {
            let _ = flow_key(odd);
            assert!(!mark_congestion(&mut odd.to_vec()) || odd.len() >= 40);
        }
        let mut v6 = vec![0u8; 60];
        (v6[0], v6[1]) = (0x60, 0x20);
        assert!(mark_congestion(&mut v6));
        assert_eq!(v6[1], 0x30);
        v6[1] = 0;
        assert!(!mark_congestion(&mut v6));
    }
}
