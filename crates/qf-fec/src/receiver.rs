//! Receiving side of FEC: learns sources and repairs, returns what was missing.
//!
//! Source lengths are protected inside each coded symbol, so a recovered QUIC
//! packet of any length comes back exactly.

use crate::lazy::LazyDecoder;
use crate::wire::{
    parse_packet, parse_repair, source_datagram_payload, source_symbol_payload,
    write_repair_coefficients, write_source_symbol, ParsedWirePacket, RepairAckEntry,
    WireAdmission, WireError, WirePacketMeta, WireProfile, WireReceiveReport, HEADER_LEN,
    SOURCE_LENGTH_LEN,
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

/// Count what one admitted symbol delivered.
fn tally(mut report: WireReceiveReport, output: &[WireDelivery]) -> WireReceiveReport {
    report.decoded_packets += output.len();
    for delivery in output {
        if let WireDelivery::Owned(packet) = delivery {
            report.recovered_packets += 1;
            report.recovered_payload_bytes += packet.data_len;
        }
    }
    report
}

/// One decoded datagram produced by the wire receiver.
///
/// `Borrowed` deliveries point into the input datagram (`start..start + len`)
/// and carry no allocation; the caller can slice its own receive buffer.
/// `Owned` deliveries are decoder-produced recoveries whose payloads live in
/// pooled blocks.
pub enum WireDelivery {
    /// Payload is `datagram[start..start + len]` of the input datagram.
    Borrowed { seq: u64, start: usize, len: usize },
    /// Decoder-recovered packet with an owned pooled payload.
    Owned(FecPacket),
}

/// Epochs this far behind the current one are stale; every other epoch starts
/// anew. Neither a wrapped counter nor a single arbitrary forward jump can
/// therefore disable FEC for good.
const STALE_EPOCH_SPAN: u32 = 1024;

/// Coded view of one systematic wire payload.
fn source_packet(
    pool: &Arc<MemoryPool>,
    sequence: u64,
    payload: &[u8],
) -> Result<FecPacket, WireError> {
    let symbol_len =
        SOURCE_LENGTH_LEN.checked_add(payload.len()).ok_or(WireError::PayloadTooLarge)?;
    if symbol_len > pool.block_size() {
        return Err(WireError::ResourceExhausted);
    }
    let mut symbol = PooledBlock::new(Arc::clone(pool));
    write_source_symbol(payload, &mut symbol)?;
    source_symbol_packet(sequence, symbol, symbol_len)
}

fn source_symbol_packet(
    sequence: u64,
    symbol: PooledBlock,
    symbol_len: usize,
) -> Result<FecPacket, WireError> {
    let pool = symbol.pool();
    FecPacket::from_pooled_blocks(sequence, Some(symbol), symbol_len, true, None, 0, pool)
        .map_err(|_| WireError::ResourceExhausted)
}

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
    let mut data = PooledBlock::new(Arc::clone(pool));
    data[..payload.len()].copy_from_slice(payload);
    let mut coefficients = PooledBlock::new(Arc::clone(pool));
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
    /// Scratch reused by the owned `receive` wrapper so the compat path does
    /// not allocate a delivery vector per datagram.
    delivery_scratch: Vec<WireDelivery>,
    /// TODO-1006 repair-ACK backlog: ids the decoder recovered in this epoch,
    /// waiting for the connection layer to report them back to the
    /// sender. Bounded FIFO - reports are best-effort feedback, so the
    /// oldest entries drop first under sustained recovery bursts.
    pending_recovered: VecDeque<RepairAckEntry>,
}

/// Upper bound on queued repair-ACK entries (TODO-1006). Larger than any
/// plausible recovery burst between two send polls; overflow drops the
/// oldest report, which is the direction that loses the least signal.
const RECOVERED_REPORT_CAP: usize = 1024;

impl WireFecReceiver {
    pub fn new(mem_pool: Arc<MemoryPool>) -> Self {
        Self {
            epoch: None,
            mem_pool,
            delivery_scratch: Vec::new(),
            pending_recovered: VecDeque::new(),
        }
    }

    /// TODO-1006 repair-ACK reporting half: true while recovered source
    /// ids wait to be reported back to the sender.
    pub fn has_pending_recovered(&self) -> bool {
        !self.pending_recovered.is_empty()
    }

    /// Drains up to `out.len()` queued recovery reports in FIFO order.
    /// Returns the number of entries written.
    pub fn drain_recovered(&mut self, out: &mut [RepairAckEntry]) -> usize {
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

    /// Borrowed-delivery receive: systematic datagrams are reported as ranges
    /// into `datagram` (zero-copy — the caller slices its own buffer), while
    /// decoder recoveries arrive `Owned`. `receive` keeps the owned-packet
    /// shape for callers that cannot hand out mutable slices.
    pub fn receive_borrowed(
        &mut self,
        datagram: &[u8],
        output: &mut Vec<WireDelivery>,
    ) -> Result<WireReceiveReport, WireError> {
        output.clear();
        let ParsedWirePacket { meta, payload } = parse_packet(datagram)?;
        let source_len = if meta.is_source() { source_datagram_payload(payload)?.len() } else { 0 };
        let report = WireReceiveReport {
            systematic: meta.is_source(),
            source_payload_bytes: source_len,
            wire_bytes: datagram.len(),
            ..WireReceiveReport::default()
        };
        let source = meta.is_source().then_some(WireDelivery::Borrowed {
            seq: meta.sequence,
            start: HEADER_LEN + SOURCE_LENGTH_LEN,
            len: source_len,
        });
        let build = |pool: &Arc<MemoryPool>| match meta.repair {
            None => source_packet(pool, meta.sequence, payload),
            Some(ordinal) => repair_packet(pool, meta, ordinal, payload),
        };
        self.admit(meta, report, source, build, output)
    }

    /// Learn one packet that QUIC already accepted as a source. `symbol` holds
    /// the source symbol exactly as the sender coded it; `recovered` receives
    /// only other sources that this one completes.
    pub fn receive_source_symbol(
        &mut self,
        meta: WirePacketMeta,
        symbol: PooledBlock,
        symbol_len: usize,
        recovered: &mut Vec<WireDelivery>,
    ) -> Result<WireReceiveReport, WireError> {
        recovered.clear();
        let source = source_symbol_payload(symbol.get(..symbol_len).unwrap_or_default())
            .and_then(source_datagram_payload)?;
        let report = WireReceiveReport {
            systematic: true,
            source_payload_bytes: source.len(),
            wire_bytes: source.len(),
            decoded_packets: 1,
            ..WireReceiveReport::default()
        };
        let build = |_: &Arc<MemoryPool>| source_symbol_packet(meta.sequence, symbol, symbol_len);
        self.admit(meta, report, None, build, recovered)
    }

    /// Receive the content of one in-QUIC repair frame.
    pub fn receive_repair_symbol(
        &mut self,
        frame: &[u8],
        recovered: &mut Vec<WireDelivery>,
    ) -> Result<WireReceiveReport, WireError> {
        recovered.clear();
        let ParsedWirePacket { meta, payload } = parse_repair(frame)?;
        let ordinal = meta.repair.ok_or(WireError::InvalidRepairMetadata)?;
        let report = WireReceiveReport { wire_bytes: frame.len(), ..WireReceiveReport::default() };
        let build = |pool: &Arc<MemoryPool>| repair_packet(pool, meta, ordinal, payload);
        self.admit(meta, report, None, build, recovered)
    }

    fn admit(
        &mut self,
        meta: WirePacketMeta,
        mut report: WireReceiveReport,
        source: Option<WireDelivery>,
        build: impl FnOnce(&Arc<MemoryPool>) -> Result<FecPacket, WireError>,
        output: &mut Vec<WireDelivery>,
    ) -> Result<WireReceiveReport, WireError> {
        let window = meta.window()?;
        let current = self.epoch.as_ref().filter(|epoch| epoch.profile.epoch == meta.profile.epoch);
        if current.is_some_and(|epoch| epoch.profile != meta.profile) {
            return Err(WireError::EpochProfileMismatch);
        }
        if self.is_stale(meta.profile.epoch, window) {
            // A late source is still valid QUIC data; only its coding context is gone.
            report.admission = WireAdmission::Stale;
            output.extend(source);
            return Ok(tally(report, output));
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
                output.extend(source);
            }
            Some(ordinal) => epoch.remember_repair((meta.sequence, ordinal)),
        }
        epoch.decoder.take_packet(packet);
        for packet in epoch.decoder.take_recovered() {
            // A reconstruction without a well-formed source is dropped. It does not
            // count as delivered, so the original still gets through when it is late.
            let Some(payload) = packet
                .payload_slice()
                .and_then(|symbol| source_symbol_payload(symbol).ok())
                .and_then(|protected| source_datagram_payload(protected).ok())
            else {
                continue;
            };
            if !epoch.delivered.insert(packet.id) {
                continue;
            }
            let Ok(recovered) =
                FecPacket::from_block(packet.id, payload, Arc::clone(&self.mem_pool))
            else {
                continue;
            };
            output.push(WireDelivery::Owned(recovered));
            if self.pending_recovered.len() >= RECOVERED_REPORT_CAP {
                self.pending_recovered.pop_front();
            }
            self.pending_recovered.push_back(RepairAckEntry {
                id: packet.id,
                payload_len: payload.len().min(usize::from(u16::MAX)) as u16,
            });
        }
        Ok(tally(report, output))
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

    /// Owned-packet wrapper over [`Self::receive_borrowed`]: borrowed ranges
    /// are materialized into pooled blocks. Kept for callers/tests that only
    /// have immutable datagram slices.
    pub fn receive(
        &mut self,
        datagram: &[u8],
        output: &mut Vec<FecPacket>,
    ) -> Result<WireReceiveReport, WireError> {
        let mut deliveries = std::mem::take(&mut self.delivery_scratch);
        let result = self.receive_borrowed(datagram, &mut deliveries);
        let report = match result {
            Ok(report) => report,
            Err(error) => {
                self.delivery_scratch = deliveries;
                return Err(error);
            }
        };
        output.clear();
        output.reserve(deliveries.len());
        for delivery in deliveries.drain(..) {
            match delivery {
                WireDelivery::Borrowed { seq, start, len } => {
                    let mut packet = FecPacket::from_block(
                        seq,
                        &datagram[start..start + len],
                        Arc::clone(&self.mem_pool),
                    )
                    .map_err(|_| WireError::PayloadTooLarge)?;
                    packet.seq = seq;
                    output.push(packet);
                }
                WireDelivery::Owned(packet) => output.push(packet),
            }
        }
        self.delivery_scratch = deliveries;
        Ok(report)
    }

    /// Borrowed variant of `receive_source_only`: the systematic payload is
    /// reported as a range into `datagram` instead of a pooled copy.
    pub fn receive_source_only_borrowed(
        &self,
        datagram: &[u8],
        output: &mut Vec<WireDelivery>,
    ) -> Result<WireReceiveReport, WireError> {
        output.clear();
        let parsed = parse_packet(datagram)?;
        let mut report = WireReceiveReport {
            systematic: parsed.meta.is_source(),
            wire_bytes: HEADER_LEN + parsed.payload.len(),
            ..WireReceiveReport::default()
        };
        if !parsed.meta.is_source() {
            return Ok(report);
        }

        let payload = source_datagram_payload(parsed.payload)?;
        report.source_payload_bytes = payload.len();
        report.decoded_packets = 1;
        let payload_off = parsed.payload.as_ptr() as usize - datagram.as_ptr() as usize;
        output.push(WireDelivery::Borrowed {
            seq: parsed.meta.sequence,
            start: payload_off + SOURCE_LENGTH_LEN,
            len: payload.len(),
        });
        Ok(report)
    }

    /// Parse a framed peer datagram while local recovery policy is Off.
    ///
    /// Systematic payloads remain deliverable to QUIC, but repairs are discarded
    /// without allocating decoder state or retaining a receive window.
    pub fn receive_source_only(
        &self,
        datagram: &[u8],
        output: &mut Vec<FecPacket>,
    ) -> Result<WireReceiveReport, WireError> {
        let mut deliveries = Vec::new();
        let report = self.receive_source_only_borrowed(datagram, &mut deliveries)?;
        output.clear();
        for delivery in deliveries.drain(..) {
            match delivery {
                WireDelivery::Borrowed { seq, start, len } => {
                    let mut packet = FecPacket::try_from_block(
                        seq,
                        &datagram[start..start + len],
                        Arc::clone(&self.mem_pool),
                    )
                    .map_err(|_| WireError::ResourceExhausted)?;
                    packet.seq = seq;
                    output.push(packet);
                }
                WireDelivery::Owned(packet) => output.push(packet),
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{encode_repair_header, write_packet};
    use crate::Encoder;

    const PROFILE: WireProfile = WireProfile { epoch: 7, source_count: 4, total_count: 8 };

    fn test_pool() -> Arc<MemoryPool> {
        Arc::new(MemoryPool::new(64, 2048))
    }

    /// Sources of very different length: a recovered one must never be cut to the
    /// length of a shorter equation.
    fn source(sequence: u64) -> Vec<u8> {
        (0..20 + sequence * 37 % 200).map(|index| (sequence * 7 + index) as u8).collect()
    }

    fn protected(source: &[u8]) -> Vec<u8> {
        [&(source.len() as u16).to_be_bytes()[..], source].concat()
    }

    fn framed(meta: WirePacketMeta, payload: &[u8]) -> Vec<u8> {
        let mut wire = vec![0u8; HEADER_LEN + payload.len()];
        assert_eq!(write_packet(meta, payload, &mut wire), Ok(wire.len()));
        wire
    }

    fn source_wire(profile: WireProfile, sequence: u64) -> Vec<u8> {
        let meta = WirePacketMeta { profile, sequence, repair: None };
        framed(meta, &protected(&source(sequence)))
    }

    /// Repair equation `ordinal` over the window that ends at `anchor`.
    fn repair(profile: WireProfile, anchor: u64, ordinal: u16) -> (WirePacketMeta, FecPacket) {
        let pool = test_pool();
        let mut encoder = Encoder::new(usize::from(profile.source_count));
        for sequence in 0..=anchor {
            let packet = source_packet(&pool, sequence, &protected(&source(sequence)));
            encoder.take_packet(packet.expect("source symbol"));
        }
        let packet = encoder.generate_repair_packet(ordinal, &pool).expect("repair");
        (WirePacketMeta { profile, sequence: anchor, repair: Some(ordinal) }, packet)
    }

    fn repair_wire(profile: WireProfile, anchor: u64, ordinal: u16) -> Vec<u8> {
        let (meta, packet) = repair(profile, anchor, ordinal);
        framed(meta, packet.payload_slice().expect("repair symbol"))
    }

    /// Feed one datagram; returns its admission and the delivered packets.
    fn receive(
        receiver: &mut WireFecReceiver,
        wire: &[u8],
    ) -> (WireAdmission, Vec<(u64, Vec<u8>)>) {
        let mut output = Vec::new();
        let report = receiver.receive(wire, &mut output).expect("valid symbol");
        let delivered = output
            .iter()
            .map(|packet| (packet.id, packet.payload_slice().unwrap_or_default().to_vec()))
            .collect();
        (report.admission, delivered)
    }

    #[test]
    fn a_missing_source_comes_back_exactly_once_and_is_reported() {
        let mut receiver = WireFecReceiver::new(test_pool());
        for sequence in [0, 2, 3] {
            let expected = (WireAdmission::Accepted, vec![(sequence, source(sequence))]);
            assert_eq!(receive(&mut receiver, &source_wire(PROFILE, sequence)), expected);
        }
        assert!(!receiver.has_pending_recovered(), "nothing was recovered yet");

        let wire = repair_wire(PROFILE, 3, 0);
        assert_eq!(receive(&mut receiver, &wire), (WireAdmission::Accepted, vec![(1, source(1))]));
        for wire in [wire, source_wire(PROFILE, 1), repair_wire(PROFILE, 3, 1)] {
            assert_eq!(receive(&mut receiver, &wire), (WireAdmission::Duplicate, vec![]));
        }

        let mut entries = [RepairAckEntry::default(); 4];
        assert_eq!(receiver.drain_recovered(&mut entries), 1);
        assert_eq!((entries[0].id, usize::from(entries[0].payload_len)), (1, source(1).len()));
        assert!(!receiver.has_pending_recovered());
    }

    #[test]
    fn borrowed_delivery_points_into_the_datagram() {
        let mut receiver = WireFecReceiver::new(test_pool());
        let wire = source_wire(PROFILE, 5);
        let mut output = Vec::new();
        for report in [
            receiver.receive_source_only_borrowed(&wire, &mut output).expect("source only"),
            receiver.receive_borrowed(&wire, &mut output).expect("source"),
        ] {
            assert_eq!((report.decoded_packets, report.source_payload_bytes), (1, source(5).len()));
            match output.as_slice() {
                [WireDelivery::Borrowed { seq: 5, start, len }] => {
                    assert_eq!(&wire[*start..start + len], source(5));
                }
                _ => panic!("one borrowed source expected"),
            }
        }
    }

    #[test]
    fn the_source_only_path_drops_repairs_and_keeps_no_state() {
        let receiver = WireFecReceiver::new(test_pool());
        let mut output = Vec::new();
        receiver.receive_source_only(&source_wire(PROFILE, 1), &mut output).expect("source");
        assert_eq!(output[0].payload_slice(), Some(&source(1)[..]));
        receiver.receive_source_only(&repair_wire(PROFILE, 3, 0), &mut output).expect("repair");
        assert!(output.is_empty());
        assert_eq!(receiver.last_rx_epoch(), None);
    }

    #[test]
    fn in_quic_symbols_recover_without_delivering_known_sources() {
        let pool = test_pool();
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut recovered = Vec::new();
        let learn = |receiver: &mut WireFecReceiver, recovered: &mut Vec<_>, sequence| {
            let mut symbol = PooledBlock::new(Arc::clone(&pool));
            let len = write_source_symbol(&protected(&source(sequence)), &mut symbol)
                .expect("source symbol");
            let meta = WirePacketMeta { profile: PROFILE, sequence, repair: None };
            receiver.receive_source_symbol(meta, symbol, len, recovered).expect("known source")
        };
        for sequence in [0, 3] {
            learn(&mut receiver, &mut recovered, sequence);
            assert!(recovered.is_empty(), "QUIC already delivered this packet");
        }
        let (meta, packet) = repair(PROFILE, 3, 0);
        let mut frame = encode_repair_header(meta).expect("repair header").to_vec();
        frame.extend_from_slice(packet.payload_slice().expect("repair symbol"));
        receiver.receive_repair_symbol(&frame, &mut recovered).expect("repair");
        assert!(recovered.is_empty(), "two sources are still missing");

        let report = learn(&mut receiver, &mut recovered, 1);
        assert_eq!(report.recovered_packets, 1);
        match recovered.as_slice() {
            [WireDelivery::Owned(packet)] => {
                assert_eq!((packet.id, packet.payload_slice()), (2, Some(&source(2)[..])));
            }
            _ => panic!("exactly the missing source must be recovered"),
        }
        let report = receiver.receive_repair_symbol(&frame, &mut recovered).expect("repair");
        assert_eq!(report.admission, WireAdmission::Duplicate);
    }

    /// Two losses in a row come back wherever they are, also across a window
    /// border, while every second packet is followed by a repair.
    #[test]
    fn a_lost_pair_comes_back_at_every_position_and_repair_phase() {
        let profile = WireProfile { source_count: 8, total_count: 24, ..PROFILE };
        for (phase, first_lost) in (0..2).flat_map(|phase| (0..24).map(move |lost| (phase, lost))) {
            let mut receiver = WireFecReceiver::new(test_pool());
            let mut received = Vec::new();
            for sequence in 0..32u64 {
                if !(first_lost..first_lost + 2).contains(&sequence) {
                    received.extend(receive(&mut receiver, &source_wire(profile, sequence)).1);
                }
                if sequence % 2 == phase {
                    let wire = repair_wire(profile, sequence, (sequence / 2) as u16);
                    received.extend(receive(&mut receiver, &wire).1);
                }
            }
            received.sort();
            let expected: Vec<_> = (0..32).map(|sequence| (sequence, source(sequence))).collect();
            assert_eq!(received, expected, "phase {phase}, loss at {first_lost}");
        }
    }

    #[test]
    fn a_broken_reconstruction_does_not_block_the_late_original() {
        let mut receiver = WireFecReceiver::new(test_pool());
        for sequence in [0, 1, 2] {
            receive(&mut receiver, &source_wire(PROFILE, sequence));
        }
        let mut wire = repair_wire(PROFILE, 3, 0);
        wire[HEADER_LEN] ^= 0xFF;
        assert_eq!(receive(&mut receiver, &wire), (WireAdmission::Accepted, vec![]));
        let expected = (WireAdmission::Accepted, vec![(3, source(3))]);
        assert_eq!(receive(&mut receiver, &source_wire(PROFILE, 3)), expected);
    }

    #[test]
    fn rejected_symbols_change_no_receive_state() {
        let pool = Arc::new(MemoryPool::new(8, 1024));
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        receive(&mut receiver, &source_wire(PROFILE, 0));
        let blocks = pool.accounting_snapshot();

        let next = WireProfile { epoch: 8, ..PROFILE };
        let first = WirePacketMeta { profile: next, sequence: 0, repair: None };
        let changed = WireProfile { total_count: 9, ..PROFILE };
        for (wire, error) in [
            (framed(first, &[0, 5, 0x40]), WireError::InvalidSourceDatagramLength),
            (source_wire(changed, 1), WireError::EpochProfileMismatch),
            // No pool block can hold this symbol.
            (
                framed(
                    WirePacketMeta { repair: Some(0), ..first },
                    &vec![1; pool.block_size() + 1],
                ),
                WireError::ResourceExhausted,
            ),
        ] {
            assert_eq!(receiver.receive(&wire, &mut Vec::new()), Err(error));
            assert_eq!(receiver.last_rx_epoch(), Some(7));
            assert_eq!(pool.accounting_snapshot(), blocks);
        }
        assert_eq!(receive(&mut receiver, &source_wire(PROFILE, 0)).0, WireAdmission::Duplicate);
        assert_eq!(receive(&mut receiver, &source_wire(next, 0)).0, WireAdmission::Accepted);
    }

    #[test]
    fn a_new_epoch_starts_over_and_late_sources_of_the_old_one_still_arrive() {
        let mut receiver = WireFecReceiver::new(test_pool());
        let next = WireProfile { epoch: 8, ..PROFILE };
        for profile in [PROFILE, next] {
            let expected = (WireAdmission::Accepted, vec![(0, source(0))]);
            assert_eq!(receive(&mut receiver, &source_wire(profile, 0)), expected);
        }
        let late = receive(&mut receiver, &source_wire(PROFILE, 1));
        assert_eq!(late, (WireAdmission::Stale, vec![(1, source(1))]));
        assert_eq!(receive(&mut receiver, &repair_wire(PROFILE, 3, 0)).0, WireAdmission::Stale);
        assert_eq!(receiver.last_rx_epoch(), Some(8));
    }

    #[test]
    fn epoch_wrap_and_forward_jumps_never_disable_the_receiver() {
        let mut receiver = WireFecReceiver::new(test_pool());
        let wire = |epoch| source_wire(WireProfile { epoch, ..PROFILE }, 0);
        // The sender wraps from the maximum to epoch 1.
        for epoch in [u32::MAX - 1, u32::MAX, 1, 2, 2 + 900_000_000, 3, 4] {
            assert_eq!(receive(&mut receiver, &wire(epoch)).0, WireAdmission::Accepted, "{epoch}");
        }
        for epoch in [3, 1, u32::MAX] {
            assert_eq!(receive(&mut receiver, &wire(epoch)).0, WireAdmission::Stale, "{epoch}");
        }
    }

    #[test]
    fn state_stays_bounded_while_losses_never_end() {
        let pool = test_pool();
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let blocks = |pool: &MemoryPool| pool.accounting_snapshot();
        let mut settled = None;
        for sequence in 0..400u64 {
            // Two of four sources are lost and one repair cannot replace both.
            if sequence % 4 < 2 {
                receive(&mut receiver, &source_wire(PROFILE, sequence));
            } else if sequence % 4 == 3 {
                receive(&mut receiver, &repair_wire(PROFILE, sequence, 0));
            }
            if sequence % 4 == 3 && sequence > 40 {
                assert_eq!(*settled.get_or_insert_with(|| blocks(&pool)), blocks(&pool));
            }
        }
        let epoch = receiver.epoch.as_ref().expect("epoch");
        assert!(epoch.delivered.len() <= RECEIVE_WINDOW_LIMIT * 4);
        assert_eq!(epoch.seen_repairs.len(), epoch.seen_repairs_limit());
        assert_eq!(receive(&mut receiver, &source_wire(PROFILE, 380)).0, WireAdmission::Stale);
    }
}
