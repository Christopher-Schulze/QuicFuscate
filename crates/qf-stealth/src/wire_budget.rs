//! One wire byte budget for padding, cover traffic, and FEC repairs.
//!
//! A censor classifies the first packets of a flow by size, direction and
//! inter-arrival. Padding, cover and FEC repairs all add bytes to that image,
//! so one `BudgetLedger` per connection pays for all of them. When it is empty
//! the packet goes out at its natural length instead of borrowing from the next
//! second.
//!
//! Spend order: repair datagrams and repair ACKs debit at production
//! time, before any later padding or cover question in wall-clock order.
//! `try_spend` is atomic — a spender either fits whole inside the
//! remaining per-second and per-burst allowance or it is denied (the
//! repair is dropped or the cover packet skipped for that tick). Repairs
//! have a second source: every protected packet earns them half of its
//! size. So they follow the traffic on a busy link and are dropped, with
//! a metric, only beyond that.

use std::time::Duration;

use crate::transport_params::EngineFamily;

/// Wire-image shape a connection commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WireShape {
    /// Pad to the packet sizes that the persona's browser sends.
    PersonaTrace,
    /// Normalize every padded packet to one configured cell size.
    FixedCell,
}

/// Operator-visible budget knobs. Zero means "no budget": `off` and
/// `performance` profiles install no ledger and add zero stealth bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireBudget {
    /// Maximum stealth bytes (repairs + padding + cover) per second. Repairs may
    /// exceed it by what the protected traffic earned them.
    pub cap_bytes_per_sec: u64,
    /// Maximum stealth bytes in a single drain/burst.
    pub cap_bytes_per_burst: u64,
}

impl WireBudget {
    /// Stealth default: enough headroom for repairs and trace padding
    /// without letting overhead dominate the flow.
    pub fn stealth_default() -> Self {
        Self { cap_bytes_per_sec: 65536, cap_bytes_per_burst: 16384 }
    }
}

/// UDP payload sizes that a browser sends as a client: an ACK, an HTTP/3 request
/// and a full Initial. Padding never invents a size outside this set.
///
/// Chromium was captured on 2026-09-22 (Chrome 154.0.8037.44, HTTP/3 download).
/// Firefox pads its Initial to 1252 bytes by its source; its other two sizes and
/// all of Safari are taken over from Chromium and unverified.
///
/// The capture also shows that after the handshake the client only answers: it
/// sends requests of the user and ACKs for server data, and nothing at all while
/// idle. So there is no packet that cover traffic could imitate on its own.
pub fn persona_packet_sizes(engine: EngineFamily) -> [usize; 3] {
    match engine {
        EngineFamily::Firefox => [40, 525, 1252],
        EngineFamily::Chromium | EngineFamily::WebKit => [40, 525, 1258],
    }
}

/// Per-connection ledger. Repairs debit at production time; padding asks
/// for the remaining allowance; an exhausted ledger means "send natural
/// length". The next second's window never borrows: bytes not spent by
/// the end of a window are gone, not carried as debt.
#[derive(Debug)]
pub struct BudgetLedger {
    budget: WireBudget,
    /// UDP payload sizes that padding may produce, ascending.
    packet_sizes: Vec<usize>,
    window_start: std::time::Instant,
    sec_spent: u64,
    burst_start: std::time::Instant,
    burst_spent: u64,
    /// Part of `sec_spent` and `burst_spent` that went to repairs.
    sec_repairs: u64,
    burst_repairs: u64,
    /// Bytes that repairs may use on top of the account. Protected traffic earns
    /// them, so the repair rate can follow the loss on a busy link as well.
    repair_credit: u64,
    /// Last time the connection asked for repairs. It asks for every packet
    /// while FEC is active and never otherwise.
    repairs_wanted: Option<std::time::Instant>,
}

const SECOND_WINDOW: Duration = Duration::from_secs(1);
const BURST_WINDOW: Duration = Duration::from_millis(200);

/// What padding and cover must leave for repairs in one window: half of the cap,
/// as long as repairs can still use it. The share shrinks with the repairs already
/// paid and with the time that is left, so whatever repairs do not need returns to
/// padding before the window ends.
fn repair_reserve(cap: u64, repairs_paid: u64, elapsed: Duration, window: Duration) -> u64 {
    let share = cap / 2;
    let left = window.saturating_sub(elapsed).as_secs_f64() / window.as_secs_f64();
    share.saturating_sub(repairs_paid).min((share as f64 * left) as u64)
}

impl BudgetLedger {
    /// New ledger. `packet_sizes` are the UDP payload sizes that padding may
    /// produce, in ascending order.
    pub fn new(budget: WireBudget, packet_sizes: &[usize], now: std::time::Instant) -> Self {
        Self {
            budget,
            packet_sizes: packet_sizes.to_vec(),
            window_start: now,
            sec_spent: 0,
            burst_start: now,
            burst_spent: 0,
            sec_repairs: 0,
            burst_repairs: 0,
            repair_credit: 0,
            repairs_wanted: None,
        }
    }

    /// Configured budget.
    pub fn budget(&self) -> WireBudget {
        self.budget
    }

    fn roll_windows(&mut self, now: std::time::Instant) {
        if now.duration_since(self.window_start) >= SECOND_WINDOW {
            self.window_start = now;
            self.sec_spent = 0;
            self.sec_repairs = 0;
        }
        if now.duration_since(self.burst_start) >= BURST_WINDOW {
            self.burst_start = now;
            self.burst_spent = 0;
            self.burst_repairs = 0;
        }
    }

    /// Bytes still spendable right now across both caps.
    fn allowance(&mut self, now: std::time::Instant) -> u64 {
        self.roll_windows(now);
        let sec_left = self.budget.cap_bytes_per_sec.saturating_sub(self.sec_spent);
        let burst_left = self.budget.cap_bytes_per_burst.saturating_sub(self.burst_spent);
        sec_left.min(burst_left)
    }

    /// Allowance that padding and cover may use. While FEC is active, repairs
    /// keep their share of both windows.
    fn spare_allowance(&mut self, now: std::time::Instant) -> u64 {
        let allowance = self.allowance(now);
        let fec_active =
            self.repairs_wanted.is_some_and(|at| now.saturating_duration_since(at) < SECOND_WINDOW);
        if !fec_active {
            return allowance;
        }
        let WireBudget { cap_bytes_per_sec, cap_bytes_per_burst, .. } = self.budget;
        let elapsed = now.saturating_duration_since(self.window_start);
        let sec = cap_bytes_per_sec.saturating_sub(self.sec_spent).saturating_sub(repair_reserve(
            cap_bytes_per_sec,
            self.sec_repairs,
            elapsed,
            SECOND_WINDOW,
        ));
        let elapsed = now.saturating_duration_since(self.burst_start);
        let burst = cap_bytes_per_burst.saturating_sub(self.burst_spent).saturating_sub(
            repair_reserve(cap_bytes_per_burst, self.burst_repairs, elapsed, BURST_WINDOW),
        );
        sec.min(burst)
    }

    /// Note one protected packet of `bytes` and tell whether a repair of that size
    /// can be paid now. Asking before coding saves the work for repairs that could
    /// never be sent.
    ///
    /// Every protected packet earns half of its size for repairs. That pays what 20%
    /// loss needs. Repairs look like the packets around them, so their number stays
    /// inconspicuous next to the traffic that earned it.
    pub fn note_protected_packet(&mut self, bytes: u64, now: std::time::Instant) -> bool {
        self.repairs_wanted = Some(now);
        self.repair_credit = (self.repair_credit + bytes / 2).min(self.budget.cap_bytes_per_burst);
        bytes <= self.repair_credit.saturating_add(self.allowance(now))
    }

    /// Atomically spend `bytes` for a repair datagram, earned bytes first.
    pub fn try_spend_repair(&mut self, bytes: u64, now: std::time::Instant) -> bool {
        let earned = bytes.min(self.repair_credit);
        let rest = bytes - earned;
        if !self.try_spend(rest, now) {
            return false;
        }
        self.repair_credit -= earned;
        self.sec_repairs += rest;
        self.burst_repairs += rest;
        true
    }

    /// Take back `bytes` that a queued repair paid but never put on the wire. They become
    /// credit for the next repair. The windows keep the debit, so the caps still hold.
    pub fn refund_repair(&mut self, bytes: u64) {
        self.repair_credit = (self.repair_credit + bytes).min(self.budget.cap_bytes_per_burst);
    }

    /// Pay the tag of `bytes` that a protected packet carries, from what the same packet
    /// earned with [`Self::note_protected_packet`].
    pub fn spend_source_tag(&mut self, bytes: u64) {
        self.repair_credit = self.repair_credit.saturating_sub(bytes);
    }

    /// Atomically spend `bytes` for cover traffic from what repairs leave over.
    pub fn try_spend_cover(&mut self, bytes: u64, now: std::time::Instant) -> bool {
        bytes <= self.spare_allowance(now) && self.try_spend(bytes, now)
    }

    /// Undo the last spend of `bytes` because nothing of it was sent.
    pub fn cancel_cover(&mut self, bytes: u64) {
        self.sec_spent = self.sec_spent.saturating_sub(bytes);
        self.burst_spent = self.burst_spent.saturating_sub(bytes);
    }

    /// Atomically spend `bytes` for a repair datagram or cover traffic.
    /// Returns `true` and debits when the full amount fits inside the
    /// remaining per-second and per-burst allowance; returns `false` and
    /// debits nothing otherwise. Callers must not emit the bytes on a
    /// `false` — a denied repair is dropped or delayed, never sent over
    /// the cap.
    pub fn try_spend(&mut self, bytes: u64, now: std::time::Instant) -> bool {
        if bytes > self.allowance(now) {
            return false;
        }
        self.sec_spent += bytes;
        self.burst_spent += bytes;
        true
    }

    /// Commit a sealed run atomically. A failed internal precondition restores
    /// the ledger's counters, leaving the run unsent.
    pub fn commit_staged_spends(&mut self, spends: &[(u64, std::time::Instant)]) -> bool {
        let previous = (self.window_start, self.sec_spent, self.burst_start, self.burst_spent);
        for &(bytes, now) in spends {
            if bytes != 0 && !self.try_spend(bytes, now) {
                (self.window_start, self.sec_spent, self.burst_start, self.burst_spent) = previous;
                return false;
            }
        }
        true
    }

    /// Padding that brings an unsealed packet of `packet_len` bytes, counted as UDP
    /// payload, exactly to the next allowed size. Zero if that needs more than
    /// `max_pad` or more than the account holds after `reserved`: the packet then
    /// keeps its natural length and never lands between two sizes. Spends nothing,
    /// see [`Self::commit_staged_spends`].
    pub fn padding(
        &mut self,
        packet_len: usize,
        max_pad: usize,
        reserved: u64,
        now: std::time::Instant,
    ) -> usize {
        let allowance = self.spare_allowance(now).saturating_sub(reserved);
        self.packet_sizes
            .iter()
            .find(|&&size| size > packet_len)
            .map(|size| size - packet_len)
            .filter(|&pad| pad <= max_pad && pad as u64 <= allowance)
            .unwrap_or(0)
    }

    /// Bytes that only repairs may use, visible to tests/metrics.
    pub fn repair_credit(&self) -> u64 {
        self.repair_credit
    }

    /// Remaining allowance visible to tests/metrics.
    pub fn remaining(&mut self, now: std::time::Instant) -> u64 {
        self.allowance(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXED: &[usize] = &[1200];

    fn make_ledger(packet_sizes: &[usize], sec: u64, burst: u64) -> BudgetLedger {
        let budget = WireBudget { cap_bytes_per_sec: sec, cap_bytes_per_burst: burst };
        BudgetLedger::new(budget, packet_sizes, std::time::Instant::now())
    }

    fn persona_ledger(sec: u64, burst: u64) -> BudgetLedger {
        make_ledger(&persona_packet_sizes(EngineFamily::Chromium), sec, burst)
    }

    /// Choose and pay padding like the send path does.
    fn pad(ledger: &mut BudgetLedger, len: usize, max: usize, now: std::time::Instant) -> usize {
        let bytes = ledger.padding(len, max, 0, now);
        assert!(ledger.commit_staged_spends(&[(bytes as u64, now)]));
        bytes
    }

    #[test]
    fn padded_packets_have_a_size_of_the_browser() {
        let now = std::time::Instant::now();
        for engine in [EngineFamily::Chromium, EngineFamily::Firefox, EngineFamily::WebKit] {
            let sizes = persona_packet_sizes(engine);
            let mut ledger = make_ledger(&sizes, 65536, 16384);
            for (len, size) in [(33, sizes[0]), (40, sizes[1]), (300, sizes[1]), (1100, sizes[2])] {
                assert_eq!(len + pad(&mut ledger, len, 1500, now), size, "{engine:?}");
            }
        }
    }

    #[test]
    fn repair_spend_shrinks_padding_allowance() {
        let mut ledger = persona_ledger(1000, 1000);
        let now = std::time::Instant::now();
        // Repair debits 400 of the 1000-byte budget.
        assert!(ledger.try_spend(400, now));
        // A padding question for a 200-byte payload may now use at most 600.
        // 525 - 200 = 325 fits; a larger request would be denied.
        assert_eq!(pad(&mut ledger, 200, 1000, now), 325);
        // Remaining: 1000 - 400 - 325 = 275.
        assert_eq!(ledger.remaining(now), 275);
    }

    #[test]
    fn staged_padding_and_batch_spend_do_not_debit_before_commit() {
        let mut ledger = make_ledger(FIXED, 1000, 1000);
        let now = std::time::Instant::now();
        assert_eq!(ledger.padding(500, 1000, 0, now), 700);
        assert_eq!(ledger.remaining(now), 1000);
        assert_eq!(ledger.padding(500, 1000, 400, now), 0);

        assert!(!ledger.commit_staged_spends(&[(400, now), (700, now)]));
        assert_eq!(ledger.remaining(now), 1000, "failed commit must restore the whole run");
        assert!(ledger.commit_staged_spends(&[(400, now), (600, now)]));
        assert_eq!(ledger.remaining(now), 0);
    }

    #[test]
    fn repairs_never_exceed_cap() {
        let mut ledger = persona_ledger(500, 500);
        let now = std::time::Instant::now();
        assert!(ledger.try_spend(300, now));
        // A 300-byte repair does not fit the remaining 200 -> denied whole.
        assert!(!ledger.try_spend(300, now));
        // But a 200-byte repair still fits exactly.
        assert!(ledger.try_spend(200, now));
        assert_eq!(ledger.remaining(now), 0);
        // Now everything is denied.
        assert!(!ledger.try_spend(1, now));
    }

    /// Padding of ordinary packets used to eat most of the budget before a repair
    /// could ask for it, so the loss reached the application.
    #[test]
    fn padding_leaves_half_of_every_window_to_repairs_while_fec_is_active() {
        let mut ledger = make_ledger(FIXED, 100_000, 10_000);
        let start = std::time::Instant::now();
        let pad_all = |ledger: &mut BudgetLedger, now| {
            std::iter::from_fn(|| Some(pad(ledger, 200, 1000, now)).filter(|&n| n > 0))
                .sum::<usize>()
        };
        assert_eq!(pad_all(&mut ledger, start), 10_000, "without FEC padding may use everything");

        let next = start + SECOND_WINDOW;
        assert!(ledger.note_protected_packet(500, next));
        assert_eq!(pad_all(&mut ledger, next), 5_000);
        assert!(!ledger.try_spend_cover(500, next));
        assert_eq!(ledger.padding(200, 1000, 0, next), 0);
        assert_eq!(ledger.remaining(next), 5_000, "the repair share is untouched");

        // Repairs paid from their share do not reduce what padding may use.
        let burst = next + BURST_WINDOW;
        assert!(ledger.try_spend_repair(4_250, burst), "250 of these bytes were earned");
        assert_eq!(pad_all(&mut ledger, burst), 5_000);

        // Late in the window repairs cannot use their whole share any more.
        let burst = burst + BURST_WINDOW;
        ledger.note_protected_packet(500, burst);
        assert_eq!(pad_all(&mut ledger, burst + BURST_WINDOW * 4 / 5), 9_000);
    }

    #[test]
    fn refunded_bytes_pay_only_for_repairs_and_never_exceed_one_burst() {
        let now = std::time::Instant::now();
        let mut ledger = persona_ledger(1_000, 1_000);
        assert!(ledger.try_spend_repair(1_000, now));
        ledger.refund_repair(400);
        assert_eq!(ledger.remaining(now), 0, "the window keeps the debit");
        assert!(!ledger.try_spend_cover(1, now));
        assert!(!ledger.try_spend_repair(401, now));
        assert!(ledger.try_spend_repair(400, now));

        ledger.refund_repair(5_000);
        assert!(!ledger.try_spend_repair(1_001, now));
        assert!(ledger.try_spend_repair(1_000, now));
    }

    #[test]
    fn repairs_may_use_the_whole_window_when_padding_does_not() {
        let now = std::time::Instant::now();
        let mut ledger = persona_ledger(1_000, 1_000);
        assert!(ledger.try_spend_repair(1_000, now));
        assert!(!ledger.try_spend_repair(1, now));
    }

    /// A fixed cap paid about one repair for nine packets on a busy link, too few
    /// for the loss there. Now the traffic itself pays for one repair in two packets.
    #[test]
    fn protected_traffic_earns_half_of_its_bytes_for_repairs() {
        let now = std::time::Instant::now();
        let mut ledger = persona_ledger(2_000, 2_000);
        assert!(ledger.try_spend(2_000, now), "padding used the account up");
        let sent = (0..1_000)
            .filter(|_| {
                ledger.note_protected_packet(1_000, now) && ledger.try_spend_repair(1_000, now)
            })
            .count();
        assert_eq!(sent, 500);

        // Credit does not pile up beyond one burst and never pays for padding.
        for _ in 0..1_000 {
            ledger.note_protected_packet(1_000, now);
        }
        assert_eq!(pad(&mut ledger, 100, 1_000, now), 0);
        assert!(ledger.try_spend_repair(2_000, now));
        assert!(!ledger.try_spend_repair(1, now));
    }

    #[test]
    fn exhausted_ledger_sends_natural_length() {
        let mut ledger = persona_ledger(100, 100);
        let now = std::time::Instant::now();
        assert!(ledger.try_spend(100, now));
        assert_eq!(pad(&mut ledger, 100, 1000, now), 0);
        // Partial padding must never be suggested: next-second window is
        // not borrowed.
        let mut ledger = persona_ledger(60, 60);
        assert_eq!(pad(&mut ledger, 100, 1000, now), 0);
    }

    #[test]
    fn burst_cap_applies_within_the_second() {
        let mut ledger = persona_ledger(100_000, 200);
        let now = std::time::Instant::now();
        assert!(ledger.try_spend(200, now));
        assert!(!ledger.try_spend(1, now));
    }

    #[test]
    fn second_window_refills_without_borrowing() {
        let mut ledger = persona_ledger(1000, 1000);
        let start = std::time::Instant::now();
        assert!(ledger.try_spend(1000, start));
        assert!(!ledger.try_spend(1, start));
        // 1.1 seconds later the second window is fresh.
        let later = start + Duration::from_millis(1100);
        assert!(ledger.try_spend(500, later));
    }

    #[test]
    fn fixed_cell_pads_to_cell_or_nothing() {
        let mut ledger = make_ledger(FIXED, 100_000, 100_000);
        let now = std::time::Instant::now();
        assert_eq!(pad(&mut ledger, 500, 2000, now), 700);
        // Payload larger than the cell goes out naturally.
        assert_eq!(pad(&mut ledger, 1300, 2000, now), 0);
        // max_pad smaller than the needed pad denies whole.
        let mut ledger = make_ledger(FIXED, 100_000, 100_000);
        assert_eq!(pad(&mut ledger, 500, 600, now), 0);
    }

    #[test]
    fn oversized_payloads_never_clamp_into_non_class_sizes() {
        let mut ledger = persona_ledger(100_000, 100_000);
        let now = std::time::Instant::now();
        // Payload larger than every class -> natural length, no pad.
        assert_eq!(pad(&mut ledger, 1400, 100, now), 0);
    }
}
