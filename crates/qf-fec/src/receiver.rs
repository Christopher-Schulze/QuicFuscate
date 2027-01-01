//! Receiving side of FEC: learns sources and repairs, returns what was missing.
//!
//! The length of a source is part of its coded symbol, so a recovered QUIC packet
//! of any length comes back exactly.

use crate::lazy::LazyDecoder;
use crate::wire::{
    parse_repair, source_symbol_payload, write_repair_coefficients, ParsedRepair, RecoveredSource,
    WireAdmission, WireError, WirePacketMeta, WireProfile, WireReceiveReport,
};
use crate::FecPacket;
use qf_memory_pool::{MemoryPool, PooledBlock};
use qf_telemetry as telemetry;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

/// Windows whose sources and repairs are still accepted.
const RECEIVE_WINDOW_LIMIT: usize = 4;
/// Anchor and ordinal of a repair.
type RepairKey = (u64, u16);

/// Epochs this far behind the current one are stale; every other epoch starts
/// anew. Neither a wrapped counter nor a single arbitrary forward jump can
/// therefore disable FEC for good.
const STALE_EPOCH_SPAN: u32 = 1024;

fn repair_packet(
    pool: &Arc<MemoryPool>,
    meta: WirePacketMeta,
    ordinal: u16,
    payload: &[u8],
) -> Result<FecPacket, WireError> {
    let window = usize::from(meta.profile.source_count);
    if window.max(payload.len()) > pool.block_size() {
        return Err(WireError::ResourceExhausted);
    }
    let mut data = PooledBlock::with_len(Arc::clone(pool), payload.len());
    data[..payload.len()].copy_from_slice(payload);
    let mut coefficients = PooledBlock::with_len(Arc::clone(pool), window);
    write_repair_coefficients(&mut coefficients[..window], ordinal);
    // Positions before the first source of the epoch are empty.
    let covered = (meta.sequence - meta.cover_start() + 1) as usize;
    coefficients[..window - covered].fill(0);
    FecPacket::from_pooled_blocks(
        meta.sequence,
        Some(data),
        payload.len(),
        false,
        Some(coefficients),
        window,
        Arc::clone(pool),
    )
    .map_err(|_| WireError::ResourceExhausted)
}

/// State of one sender epoch. Sequence numbers restart with every epoch, so
/// nothing in here may outlive it.
struct Epoch {
    profile: WireProfile,
    decoder: LazyDecoder,
    newest_window: u32,
    /// Sources that were received or recovered in the retained windows.
    delivered: HashSet<u64>,
    seen_repairs: HashSet<RepairKey>,
    seen_repair_order: VecDeque<RepairKey>,
}

impl Epoch {
    fn new(profile: WireProfile, pool: Arc<MemoryPool>) -> Self {
        Self {
            profile,
            decoder: LazyDecoder::new(usize::from(profile.source_count), pool),
            newest_window: 0,
            delivered: HashSet::new(),
            seen_repairs: HashSet::new(),
            seen_repair_order: VecDeque::new(),
        }
    }

    fn seen_repairs_limit(&self) -> usize {
        usize::from(self.profile.total_count - self.profile.source_count) * RECEIVE_WINDOW_LIMIT
    }

    /// Whether the symbol cannot add anything: a known source or repair, or an
    /// equation whose sources all arrived.
    fn is_duplicate(&self, meta: WirePacketMeta) -> bool {
        match meta.repair {
            None => self.delivered.contains(&meta.sequence),
            Some(ordinal) => {
                self.seen_repairs.contains(&(meta.sequence, ordinal))
                    || (meta.cover_start()..=meta.sequence)
                        .all(|source| self.delivered.contains(&source))
            }
        }
    }

    fn remember_repair(&mut self, key: RepairKey) {
        if self.seen_repair_order.len() >= self.seen_repairs_limit() {
            if let Some(oldest) = self.seen_repair_order.pop_front() {
                self.seen_repairs.remove(&oldest);
                telemetry::FEC_DECODER_DEDUP_EVICTIONS.inc();
            }
        }
        self.seen_repairs.insert(key);
        self.seen_repair_order.push_back(key);
    }

    /// Move the receive horizon. A repair reaches back at most one window, so
    /// nothing older than the retained windows is needed.
    fn advance_to(&mut self, window: u32) {
        if window <= self.newest_window {
            return;
        }
        self.newest_window = window;
        let oldest = window.saturating_sub(RECEIVE_WINDOW_LIMIT as u32 - 1);
        let horizon = u64::from(oldest) * u64::from(self.profile.source_count);
        self.decoder.forget_before(horizon);
        self.delivered.retain(|&source| source >= horizon);
    }
}

/// Receive state of the current epoch. A symbol changes it only after the
/// symbol itself and every buffer it needs were validated.
pub struct WireFecReceiver {
    /// `None` until the first admitted symbol.
    epoch: Option<Epoch>,
    mem_pool: Arc<MemoryPool>,
    /// TODO-1006 repair-ACK backlog: ids the decoder recovered in this epoch,
    /// waiting for the connection layer to report them back to the
    /// sender. Bounded FIFO - reports are best-effort feedback, so the
    /// oldest entries drop first under sustained recovery bursts.
    pending_recovered: VecDeque<RecoveredSource>,
}

/// Upper bound on queued repair-ACK entries (TODO-1006). Larger than any
/// plausible recovery burst between two send polls; overflow drops the
/// oldest report, which is the direction that loses the least signal.
const RECOVERED_REPORT_CAP: usize = 1024;

impl WireFecReceiver {
    pub fn new(mem_pool: Arc<MemoryPool>) -> Self {
        Self { epoch: None, mem_pool, pending_recovered: VecDeque::new() }
    }

    /// TODO-1006 repair-ACK reporting half: true while recovered source
    /// ids wait to be reported back to the sender.
    pub fn has_pending_recovered(&self) -> bool {
        !self.pending_recovered.is_empty()
    }

    /// Drains up to `out.len()` queued recovery reports in FIFO order.
    /// Returns the number of entries written.
    pub fn drain_recovered(&mut self, out: &mut [RecoveredSource]) -> usize {
        let count = out.len().min(self.pending_recovered.len());
        for (slot, entry) in out.iter_mut().zip(self.pending_recovered.drain(..count)) {
            *slot = entry;
        }
        count
    }

    /// Current wire epoch, stamped onto emitted repair-ACK reports so the
    /// peer can drop reports that refer to a rotated sequence space.
    pub fn last_rx_epoch(&self) -> Option<u32> {
        self.epoch.as_ref().map(|epoch| epoch.profile.epoch)
    }

    /// Learn one packet that QUIC already accepted as a source. `symbol` holds
    /// the source symbol exactly as the sender coded it. `recovered` receives
    /// the other packets that this one completes.
    pub fn receive_source_symbol(
        &mut self,
        meta: WirePacketMeta,
        symbol: PooledBlock,
        symbol_len: usize,
        recovered: &mut Vec<FecPacket>,
    ) -> Result<WireReceiveReport, WireError> {
        recovered.clear();
        let packet = source_symbol_payload(symbol.get(..symbol_len).unwrap_or_default())?;
        let report = WireReceiveReport::raw_source(packet.len());
        let build = |_: &Arc<MemoryPool>| {
            let pool = symbol.pool();
            FecPacket::from_pooled_blocks(
                meta.sequence,
                Some(symbol),
                symbol_len,
                true,
                None,
                0,
                pool,
            )
            .map_err(|_| WireError::ResourceExhausted)
        };
        self.admit(meta, report, build, recovered)
    }

    /// Learn one repair and put the packets that it recovers into `recovered`.
    pub fn receive_repair_symbol(
        &mut self,
        frame: &[u8],
        recovered: &mut Vec<FecPacket>,
    ) -> Result<WireReceiveReport, WireError> {
        recovered.clear();
        let ParsedRepair { meta, symbol } = parse_repair(frame)?;
        let ordinal = meta.repair.ok_or(WireError::InvalidRepairMetadata)?;
        let report = WireReceiveReport { wire_bytes: frame.len(), ..WireReceiveReport::default() };
        let build = |pool: &Arc<MemoryPool>| repair_packet(pool, meta, ordinal, symbol);
        self.admit(meta, report, build, recovered)
    }

    fn admit(
        &mut self,
        meta: WirePacketMeta,
        mut report: WireReceiveReport,
        build: impl FnOnce(&Arc<MemoryPool>) -> Result<FecPacket, WireError>,
        output: &mut Vec<FecPacket>,
    ) -> Result<WireReceiveReport, WireError> {
        let window = meta.window()?;
        let current = self.epoch.as_ref().filter(|epoch| epoch.profile.epoch == meta.profile.epoch);
        if current.is_some_and(|epoch| epoch.profile != meta.profile) {
            return Err(WireError::EpochProfileMismatch);
        }
        if self.is_stale(meta.profile.epoch, window) {
            report.admission = WireAdmission::Stale;
            return Ok(report);
        }
        if current.is_some_and(|epoch| epoch.is_duplicate(meta)) {
            report.admission = WireAdmission::Duplicate;
            return Ok(report);
        }
        let starts_epoch = current.is_none();
        let packet = build(&self.mem_pool)?;

        // Only an admitted symbol reaches this point and changes state.
        if starts_epoch {
            self.epoch = None;
            self.pending_recovered.clear();
        }
        let epoch =
            self.epoch.get_or_insert_with(|| Epoch::new(meta.profile, Arc::clone(&self.mem_pool)));
        epoch.advance_to(window);
        match meta.repair {
            None => {
                epoch.delivered.insert(meta.sequence);
            }
            Some(ordinal) => epoch.remember_repair((meta.sequence, ordinal)),
        }
        epoch.decoder.take_packet(packet);
        for symbol in epoch.decoder.take_recovered() {
            // A reconstruction without a well-formed packet is dropped. It does not
            // count as delivered, so the original is still learned when it is late.
            let Some(payload) =
                symbol.payload_slice().and_then(|symbol| source_symbol_payload(symbol).ok())
            else {
                continue;
            };
            if !epoch.delivered.insert(symbol.id) {
                continue;
            }
            let Ok(packet) = FecPacket::from_block(symbol.id, payload, Arc::clone(&self.mem_pool))
            else {
                continue;
            };
            report.decoded_packets += 1;
            report.recovered_packets += 1;
            report.recovered_payload_bytes += payload.len();
            output.push(packet);
            if self.pending_recovered.len() >= RECOVERED_REPORT_CAP {
                self.pending_recovered.pop_front();
            }
            // Sequence numbers have 32 bits on the wire.
            self.pending_recovered.push_back(RecoveredSource {
                sequence: symbol.id as u32,
                packet_len: payload.len() as u16,
            });
        }
        Ok(report)
    }

    fn is_stale(&self, epoch: u32, window: u32) -> bool {
        let Some(current) = &self.epoch else {
            return false;
        };
        match current.profile.epoch.wrapping_sub(epoch) {
            0 => current.newest_window.saturating_sub(window) as usize >= RECEIVE_WINDOW_LIMIT,
            behind => behind <= STALE_EPOCH_SPAN,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::encode_repair_header;
    use crate::Encoder;

    const PROFILE: WireProfile = WireProfile { epoch: 7, source_count: 4, total_count: 8 };

    fn test_pool() -> Arc<MemoryPool> {
        Arc::new(MemoryPool::new(64, 2048))
    }

    /// Packets of very different length: a recovered one must never be cut to the
    /// length of a shorter equation.
    fn packet(sequence: u64) -> Vec<u8> {
        (0..20 + sequence * 37 % 200).map(|index| (sequence * 7 + index) as u8).collect()
    }

    fn symbol(sequence: u64) -> Vec<u8> {
        let packet = packet(sequence);
        [&(packet.len() as u16).to_be_bytes()[..], &packet].concat()
    }

    /// Frame with repair equation `ordinal` over the window that ends at `anchor`.
    fn repair_frame(profile: WireProfile, anchor: u64, ordinal: u16) -> Vec<u8> {
        let pool = test_pool();
        let mut encoder = Encoder::new(usize::from(profile.source_count));
        for sequence in 0..=anchor {
            let source = FecPacket::from_block(sequence, &symbol(sequence), Arc::clone(&pool));
            encoder.take_packet(source.expect("source"));
        }
        let repair = encoder.generate_repair_packet(ordinal, &pool).expect("repair");
        let meta = WirePacketMeta { profile, sequence: anchor, repair: Some(ordinal) };
        let header = encode_repair_header(meta).expect("repair header");
        [&header[..], repair.payload_slice().expect("repair symbol")].concat()
    }

    type Outcome = Result<(WireAdmission, Vec<(u64, Vec<u8>)>), WireError>;

    fn outcome(report: Result<WireReceiveReport, WireError>, recovered: &[FecPacket]) -> Outcome {
        let packets = recovered
            .iter()
            .map(|packet| (packet.id, packet.payload_slice().unwrap_or_default().to_vec()))
            .collect::<Vec<_>>();
        report.map(|report| {
            assert_eq!(report.recovered_packets, packets.len());
            (report.admission, packets)
        })
    }

    fn learn(receiver: &mut WireFecReceiver, profile: WireProfile, sequence: u64) -> Outcome {
        let mut block = PooledBlock::new(Arc::clone(&receiver.mem_pool));
        let symbol = symbol(sequence);
        block[..symbol.len()].copy_from_slice(&symbol);
        let meta = WirePacketMeta { profile, sequence, repair: None };
        let mut recovered = Vec::new();
        let report = receiver.receive_source_symbol(meta, block, symbol.len(), &mut recovered);
        outcome(report, &recovered)
    }

    fn repair(receiver: &mut WireFecReceiver, frame: &[u8]) -> Outcome {
        let mut recovered = Vec::new();
        let report = receiver.receive_repair_symbol(frame, &mut recovered);
        outcome(report, &recovered)
    }

    const NOTHING_NEW: Outcome = Ok((WireAdmission::Accepted, Vec::new()));

    #[test]
    fn a_missing_packet_comes_back_exactly_once_and_is_reported() {
        let mut receiver = WireFecReceiver::new(test_pool());
        for sequence in [0, 2, 3] {
            assert_eq!(learn(&mut receiver, PROFILE, sequence), NOTHING_NEW);
        }
        assert!(!receiver.has_pending_recovered(), "nothing was recovered yet");

        let frame = repair_frame(PROFILE, 3, 0);
        let expected = Ok((WireAdmission::Accepted, vec![(1, packet(1))]));
        assert_eq!(repair(&mut receiver, &frame), expected);
        let duplicate = Ok((WireAdmission::Duplicate, vec![]));
        assert_eq!(repair(&mut receiver, &frame), duplicate);
        assert_eq!(repair(&mut receiver, &repair_frame(PROFILE, 3, 1)), duplicate);
        assert_eq!(learn(&mut receiver, PROFILE, 1), duplicate);

        let mut entries = [RecoveredSource::default(); 4];
        assert_eq!(receiver.drain_recovered(&mut entries), 1);
        assert_eq!((entries[0].sequence, usize::from(entries[0].packet_len)), (1, packet(1).len()));
        assert!(!receiver.has_pending_recovered());
    }

    #[test]
    fn a_late_packet_completes_the_repair_that_waits_for_it() {
        let mut receiver = WireFecReceiver::new(test_pool());
        for sequence in [0, 3] {
            assert_eq!(learn(&mut receiver, PROFILE, sequence), NOTHING_NEW);
        }
        assert_eq!(repair(&mut receiver, &repair_frame(PROFILE, 3, 0)), NOTHING_NEW);
        let expected = Ok((WireAdmission::Accepted, vec![(2, packet(2))]));
        assert_eq!(learn(&mut receiver, PROFILE, 1), expected);
    }

    /// Two losses in a row come back wherever they are, also across a window
    /// border, while every second packet is followed by a repair.
    #[test]
    fn a_lost_pair_comes_back_at_every_position_and_repair_phase() {
        let profile = WireProfile { source_count: 8, total_count: 24, ..PROFILE };
        for (phase, lost) in (0..2).flat_map(|phase| (0..24).map(move |lost| (phase, lost))) {
            let mut receiver = WireFecReceiver::new(test_pool());
            let mut recovered = Vec::new();
            for sequence in 0..32u64 {
                if !(lost..lost + 2).contains(&sequence) {
                    recovered.extend(learn(&mut receiver, profile, sequence).expect("source").1);
                }
                if sequence % 2 == phase {
                    let frame = repair_frame(profile, sequence, (sequence / 2) as u16);
                    recovered.extend(repair(&mut receiver, &frame).expect("repair").1);
                }
            }
            recovered.sort();
            let expected = [lost, lost + 1].map(|sequence| (sequence, packet(sequence)));
            assert_eq!(recovered, expected, "phase {phase}, loss at {lost}");
        }
    }

    #[test]
    fn a_broken_reconstruction_does_not_hide_the_late_original() {
        let mut receiver = WireFecReceiver::new(test_pool());
        for sequence in [0, 1, 2] {
            learn(&mut receiver, PROFILE, sequence).expect("source");
        }
        let mut frame = repair_frame(PROFILE, 3, 0);
        frame[crate::wire::REPAIR_HEADER_LEN] ^= 0xFF;
        assert_eq!(repair(&mut receiver, &frame), NOTHING_NEW);
        assert_eq!(learn(&mut receiver, PROFILE, 3), NOTHING_NEW);
    }

    #[test]
    fn rejected_symbols_change_no_receive_state() {
        let pool = Arc::new(MemoryPool::new(8, 1024));
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        learn(&mut receiver, PROFILE, 0).expect("source");
        let blocks = pool.accounting_snapshot();

        let next = WireProfile { epoch: 8, ..PROFILE };
        let mut too_long = repair_frame(next, 3, 0);
        too_long.resize(crate::wire::REPAIR_HEADER_LEN + pool.block_size() + 1, 1);
        assert_eq!(repair(&mut receiver, &too_long), Err(WireError::ResourceExhausted));
        let changed = WireProfile { total_count: 9, ..PROFILE };
        assert_eq!(learn(&mut receiver, changed, 1), Err(WireError::EpochProfileMismatch));
        let meta = WirePacketMeta { profile: next, sequence: 0, repair: None };
        let empty = PooledBlock::new(Arc::clone(&pool));
        assert_eq!(
            receiver.receive_source_symbol(meta, empty, 0, &mut Vec::new()),
            Err(WireError::InvalidSourceSymbolLength)
        );

        assert_eq!(receiver.last_rx_epoch(), Some(7));
        assert_eq!(pool.accounting_snapshot(), blocks);
        assert_eq!(learn(&mut receiver, PROFILE, 0), Ok((WireAdmission::Duplicate, vec![])));
        assert_eq!(learn(&mut receiver, next, 0), NOTHING_NEW);
        assert_eq!(receiver.last_rx_epoch(), Some(8));
    }

    #[test]
    fn epochs_replace_each_other_in_order_and_survive_the_wrap() {
        let mut receiver = WireFecReceiver::new(test_pool());
        let of = |epoch| WireProfile { epoch, ..PROFILE };
        // The sender wraps from the maximum to epoch 1.
        for epoch in [u32::MAX - 1, u32::MAX, 1, 2, 2 + 900_000_000, 3, 4] {
            assert_eq!(learn(&mut receiver, of(epoch), 0), NOTHING_NEW, "epoch {epoch}");
            assert_eq!(receiver.last_rx_epoch(), Some(epoch));
        }
        for epoch in [3, 1, u32::MAX] {
            let stale = Ok((WireAdmission::Stale, vec![]));
            assert_eq!(learn(&mut receiver, of(epoch), 1), stale, "epoch {epoch}");
            assert_eq!(repair(&mut receiver, &repair_frame(of(epoch), 3, 0)), stale);
        }
        assert_eq!(receiver.last_rx_epoch(), Some(4));
    }

    #[test]
    fn state_stays_bounded_while_losses_never_end() {
        let pool = test_pool();
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut settled = None;
        for sequence in 0..400u64 {
            // Two of four packets are lost and one repair cannot replace both.
            if sequence % 4 < 2 {
                learn(&mut receiver, PROFILE, sequence).expect("source");
            } else if sequence % 4 == 3 {
                repair(&mut receiver, &repair_frame(PROFILE, sequence, 0)).expect("repair");
                if sequence > 40 {
                    let blocks = pool.accounting_snapshot();
                    assert_eq!(*settled.get_or_insert(blocks), blocks);
                }
            }
        }
        let epoch = receiver.epoch.as_ref().expect("epoch");
        assert!(epoch.delivered.len() <= RECEIVE_WINDOW_LIMIT * 4);
        assert_eq!(epoch.seen_repairs.len(), epoch.seen_repairs_limit());
        assert_eq!(learn(&mut receiver, PROFILE, 380), Ok((WireAdmission::Stale, vec![])));
    }
}
