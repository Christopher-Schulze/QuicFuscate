//! Versioned, MTU-bounded wire framing for active forward error correction.
//!
//! Zero mode deliberately bypasses this module. Active modes use a fixed-size
//! header and derive repair coefficients from the transmitted profile and
//! repair ordinal. Source lengths are protected inside each coded symbol so a
//! recovered variable-length QUIC datagram can be restored exactly.

use crate::{FecMode, FecPacket, FecRuntimePolicy, DEFAULT_FOUNTAIN_SEED};
use qf_memory_pool::{MemoryPool, PooledBlock};
use qf_telemetry as telemetry;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

const RECEIVE_WINDOW_LIMIT: usize = 4;
type RepairKey = (u64, u16, u8);

pub use crate::wire::{
    is_framed, is_repair_ack, parse_packet, parse_repair_ack, source_symbol_payload, write_packet,
    write_repair_ack, write_source_symbol, ParsedRepairAck, ParsedWirePacket, RepairAckEntry,
    WireAdmission, WireCodec, WireError, WirePacketMeta, WireProfile, WireReceiveReport,
    HEADER_LEN, MAGIC, MAX_DATAGRAM_OVERHEAD, MAX_GF8_BLOCK_SOURCE_COUNT, MAX_REPAIR_ACK_ENTRIES,
    MAX_SOURCE_COUNT, MAX_TOTAL_COUNT, REPAIR_ACK_ENTRY_LEN, SOURCE_LENGTH_LEN,
    SYSTEMATIC_REPAIR_INDEX, VERSION,
};
use crate::wire::{parse_repair, source_datagram_payload, WireMode};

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

fn copy_to_pooled_block(pool: &Arc<MemoryPool>, data: &[u8]) -> Option<PooledBlock> {
    if data.len() > pool.block_size() {
        return None;
    }
    let mut block = PooledBlock::new(Arc::clone(pool));
    block[..data.len()].copy_from_slice(data);
    Some(block)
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

#[doc(hidden)]
pub fn codec_for_mode(mode: FecMode, block_source_count: usize) -> Result<WireCodec, WireError> {
    let mode = match mode {
        FecMode::Zero => WireMode::Zero,
        FecMode::Light => WireMode::Light,
        FecMode::Normal => WireMode::Normal,
        FecMode::Medium => WireMode::Medium,
        FecMode::Strong => WireMode::Strong,
        FecMode::Extreme => WireMode::Extreme,
        FecMode::Ultra => WireMode::Ultra,
        FecMode::Fountain => WireMode::Fountain,
        FecMode::Streaming => WireMode::Streaming,
    };
    WireCodec::for_mode(mode, block_source_count)
}

/// Epochs this far behind the current one are stale; every other epoch starts
/// anew. Neither a wrapped counter nor a single arbitrary forward jump can
/// therefore disable FEC for good.
const STALE_EPOCH_SPAN: u32 = 1024;

fn window_start(meta: WirePacketMeta) -> u64 {
    u64::from(meta.window) * u64::from(meta.profile.source_count)
}

/// Coded view of one systematic wire payload.
fn source_packet(
    pool: &Arc<MemoryPool>,
    meta: WirePacketMeta,
    payload: &[u8],
) -> Result<FecPacket, WireError> {
    let symbol_len =
        SOURCE_LENGTH_LEN.checked_add(payload.len()).ok_or(WireError::PayloadTooLarge)?;
    if symbol_len > pool.block_size() {
        return Err(WireError::ResourceExhausted);
    }
    let mut symbol = PooledBlock::new(Arc::clone(pool));
    write_source_symbol(payload, &mut symbol)?;
    source_symbol_packet(meta, symbol, symbol_len)
}

fn source_symbol_packet(
    meta: WirePacketMeta,
    symbol: PooledBlock,
    symbol_len: usize,
) -> Result<FecPacket, WireError> {
    let internal_id = if meta.profile.codec == WireCodec::Fountain {
        // Fountain decoders address sources relative to their window. `validate()` already
        // binds the sequence to the window; an unchecked subtraction would still turn a
        // broken caller into a wrapped source id.
        meta.sequence
            .checked_sub(window_start(meta))
            .filter(|offset| *offset < u64::from(meta.profile.source_count))
            .ok_or(WireError::SourceOutsideWindow)?
    } else {
        meta.sequence
    };
    let pool = symbol.pool();
    let mut packet =
        FecPacket::from_pooled_blocks(internal_id, Some(symbol), symbol_len, true, None, 0, pool)
            .map_err(|_| WireError::ResourceExhausted)?;
    packet.seq = meta.sequence;
    Ok(packet)
}

fn repair_packet(
    pool: &Arc<MemoryPool>,
    meta: WirePacketMeta,
    payload: &[u8],
) -> Result<FecPacket, WireError> {
    let profile = meta.profile;
    let block_source_count = profile.block_source_count();
    if profile.codec != WireCodec::Fountain
        && profile.codec.coefficient_len(block_source_count)? > pool.block_size()
    {
        return Err(WireError::ResourceExhausted);
    }
    let data = copy_to_pooled_block(pool, payload).ok_or(WireError::ResourceExhausted)?;
    let depth = u64::from(profile.interleave_depth);
    let block_start = window_start(meta).saturating_add(u64::from(meta.block_index));
    let (coefficients, coefficient_len) = if profile.codec == WireCodec::Fountain {
        (None, 0)
    } else {
        let mut coefficients = PooledBlock::new(Arc::clone(pool));
        let coefficient_len = profile.codec.write_repair_coefficients(
            block_source_count,
            meta.repair_index,
            &mut coefficients,
        )?;
        if profile.codec == WireCodec::StreamingGf8 {
            // Lane sources from `start` to the anchor, both included.
            let lane_span = |start: u64| {
                (meta.sequence.saturating_sub(start) / depth)
                    .saturating_add(1)
                    .min(u64::from(block_source_count)) as usize
            };
            if meta.sliding {
                // Sliding-window equation (TODO-1018): anchored at `meta.sequence`, it covers
                // the trailing lane sources ending there, including those of the previous
                // aligned window. Positions below the lane's first source are zeroed.
                let prefix = coefficient_len.saturating_sub(lane_span(u64::from(meta.block_index)));
                coefficients[..prefix].fill(0);
            } else {
                let span = lane_span(block_start);
                if span > coefficient_len {
                    return Err(WireError::ResourceExhausted);
                }
                coefficients[span..coefficient_len].fill(0);
            }
        }
        (Some(coefficients), coefficient_len)
    };
    // An aligned streaming equation is stored at its block end; every other equation is already
    // anchored where the decoder expects it.
    let decoder_anchor = if profile.codec == WireCodec::StreamingGf8 && !meta.sliding {
        block_start.saturating_add(u64::from(block_source_count).saturating_sub(1) * depth)
    } else {
        meta.sequence
    };
    let mut packet = FecPacket::from_pooled_blocks(
        decoder_anchor,
        Some(data),
        payload.len(),
        false,
        coefficients,
        coefficient_len,
        Arc::clone(pool),
    )
    .map_err(|_| WireError::ResourceExhausted)?;
    packet.seq = (u64::from(meta.repair_index) << 4) | u64::from(meta.block_index);
    Ok(packet)
}

struct ReceiveWindow {
    profile: WireProfile,
    window: u32,
    decoder: crate::InterleavedDecoder,
    delivered: HashSet<u64>,
    seen_repairs: HashSet<RepairKey>,
    seen_repair_order: VecDeque<RepairKey>,
    seen_repairs_limit: usize,
    fountain_repair_ids: Vec<Option<u64>>,
    fountain_symbol_ids: HashSet<u64>,
    mem_pool: Arc<MemoryPool>,
}

impl ReceiveWindow {
    fn new(
        profile: WireProfile,
        window: u32,
        mem_pool: Arc<MemoryPool>,
        policy: &FecRuntimePolicy,
        fountain_seed: u64,
    ) -> Self {
        let seen_repairs_limit = (profile.total_count - profile.source_count) as usize;
        let fountain_repair_limit =
            if profile.codec == WireCodec::Fountain { seen_repairs_limit } else { 0 };
        Self {
            profile,
            window,
            decoder: crate::InterleavedDecoder::new_for_wire(
                profile,
                Arc::clone(&mem_pool),
                policy,
                fountain_seed,
            ),
            delivered: HashSet::with_capacity(profile.source_count as usize),
            seen_repairs: HashSet::with_capacity(seen_repairs_limit),
            seen_repair_order: VecDeque::with_capacity(seen_repairs_limit),
            seen_repairs_limit,
            fountain_repair_ids: vec![None; fountain_repair_limit],
            fountain_symbol_ids: HashSet::with_capacity(fountain_repair_limit),
            mem_pool,
        }
    }

    fn fountain_repair_seen(&self, meta: WirePacketMeta) -> bool {
        let ordinal = meta.repair_index as usize;
        self.fountain_repair_ids.get(ordinal).and_then(|symbol_id| *symbol_id).is_some()
            || self.fountain_symbol_ids.contains(&meta.sequence)
    }

    fn remember_fountain_repair(&mut self, meta: WirePacketMeta) -> bool {
        if self.fountain_repair_seen(meta) {
            telemetry::FEC_FOUNTAIN_DECODER_ADMISSION_REJECTIONS.inc();
            return false;
        }
        let ordinal = meta.repair_index as usize;
        let Some(slot) = self.fountain_repair_ids.get_mut(ordinal) else {
            return false;
        };
        *slot = Some(meta.sequence);
        self.fountain_symbol_ids.insert(meta.sequence);
        true
    }

    fn remember_repair(&mut self, key: RepairKey) -> bool {
        if self.seen_repairs.contains(&key) {
            return false;
        }
        if self.seen_repairs_limit > 0 && self.seen_repairs.len() >= self.seen_repairs_limit {
            if let Some(oldest) = self.seen_repair_order.pop_front() {
                self.seen_repairs.remove(&oldest);
                telemetry::FEC_DECODER_DEDUP_EVICTIONS.inc();
            }
        }
        self.seen_repairs.insert(key);
        self.seen_repair_order.push_back(key);
        true
    }

    /// Whether the symbol cannot add anything: a known source or repair, or a
    /// streaming equation whose sources were all delivered.
    fn is_duplicate(&self, meta: WirePacketMeta, delivered_global: &HashSet<u64>) -> bool {
        if meta.systematic {
            return self.delivered.contains(&meta.sequence);
        }
        if meta.profile.codec == WireCodec::Fountain {
            let seen = self.fountain_repair_seen(meta);
            if seen {
                telemetry::FEC_FOUNTAIN_DECODER_ADMISSION_REJECTIONS.inc();
            }
            return seen;
        }
        self.seen_repairs.contains(&repair_key(meta))
            || (meta.profile.codec == WireCodec::StreamingGf8
                && !self.streaming_repair_has_missing_source(meta, delivered_global))
    }

    /// Emit one recovered source, unless it was delivered before or the
    /// reconstruction does not hold a well-formed source.
    fn emit_recovered(
        &mut self,
        packet: FecPacket,
        output: &mut Vec<WireDelivery>,
        pending: &mut VecDeque<RepairAckEntry>,
        delivered_global: &mut HashSet<u64>,
    ) {
        let global_id = if self.profile.codec == WireCodec::Fountain {
            u64::from(self.window) * u64::from(self.profile.source_count) + packet.id
        } else {
            packet.id
        };
        let Some(payload) = packet
            .payload_slice()
            .and_then(|symbol| source_symbol_payload(symbol).ok())
            .and_then(|protected| source_datagram_payload(protected).ok())
        else {
            return;
        };
        // Sliding repairs can recover sources whose aligned home is a
        // sibling window; dedup against the receiver-global set so each
        // source is emitted exactly once regardless of which window's
        // equation recovered it (TODO-1018).
        self.delivered.insert(global_id);
        if !delivered_global.insert(global_id) {
            return;
        }
        let Ok(mut recovered) =
            FecPacket::from_block(global_id, payload, Arc::clone(&self.mem_pool))
        else {
            return;
        };
        recovered.seq = global_id;
        output.push(WireDelivery::Owned(recovered));
        if pending.len() >= RECOVERED_REPORT_CAP {
            pending.pop_front();
        }
        pending.push_back(RepairAckEntry {
            id: global_id,
            payload_len: payload.len().min(u16::MAX as usize) as u16,
        });
    }

    /// Borrow a known source symbol by id for cross-window seeding of
    /// sliding equations (TODO-1018).
    fn known_source(&self, seq: u64) -> Option<&[u8]> {
        self.decoder.known_source(seq)
    }

    /// Whether this window's decoder retains an equation that covers
    /// `seq` (TODO-1018). Only a *sliding* equation can cover sources
    /// outside this window's aligned range.
    fn pending_covers(&self, seq: u64) -> bool {
        self.decoder.pending_covers(seq)
    }

    /// Drain any recovered sources currently queued in the decoder and
    /// emit them through the shared dedup path.
    fn drain_decoder_recoveries(
        &mut self,
        output: &mut Vec<WireDelivery>,
        pending: &mut VecDeque<RepairAckEntry>,
        delivered_global: &mut HashSet<u64>,
    ) {
        let mut recovered = if self.decoder.full_recovery_needed() {
            self.decoder.get_result().unwrap_or_default()
        } else {
            self.decoder.get_partial_result()
        };
        // Some backends (Fountain, GF16) may have partial progress even when a full
        // recovery attempt returns no new packets. Drain the partial queue too, so
        // any recovered sources are not lost when the window advances.
        if recovered.is_empty() {
            recovered = self.decoder.get_partial_result();
        }
        for packet in recovered {
            self.emit_recovered(packet, output, pending, delivered_global);
        }
    }

    fn streaming_repair_has_missing_source(
        &self,
        meta: WirePacketMeta,
        delivered_global: &HashSet<u64>,
    ) -> bool {
        // Sliding coverage may start before this window's aligned range; the
        // receiver-global set tracks deliveries across all retained windows.
        let start = if meta.sliding {
            meta.sliding_cover_start()
        } else {
            window_start(meta).saturating_add(u64::from(meta.block_index))
        };
        (start..=meta.sequence)
            .step_by(usize::from(self.profile.interleave_depth.max(1)))
            .any(|seq| !delivered_global.contains(&seq) && !self.delivered.contains(&seq))
    }

    /// Feed one admitted symbol. `source` is the delivery of a systematic
    /// symbol; it is `None` when QUIC already received the packet itself.
    fn receive(
        &mut self,
        meta: WirePacketMeta,
        packet: FecPacket,
        source: Option<WireDelivery>,
        output: &mut Vec<WireDelivery>,
        pending: &mut VecDeque<RepairAckEntry>,
        delivered_global: &mut HashSet<u64>,
    ) {
        if meta.systematic {
            if self.delivered.insert(meta.sequence) && delivered_global.insert(meta.sequence) {
                output.extend(source);
            }
        } else {
            let admitted = if meta.profile.codec == WireCodec::Fountain {
                self.remember_fountain_repair(meta)
            } else {
                self.remember_repair(repair_key(meta))
            };
            if !admitted {
                return;
            }
        }
        self.decoder.take_packet(packet);
        if self.decoder.recovery_needed() {
            self.drain_decoder_recoveries(output, pending, delivered_global);
        }
    }
}

fn repair_key(meta: WirePacketMeta) -> RepairKey {
    (meta.sequence, meta.repair_index, meta.block_index)
}

/// Receive state of the current epoch. A symbol changes it only after the
/// symbol itself and every buffer it needs were validated.
pub struct WireFecReceiver {
    /// Profile of the current epoch; `None` until the first admitted symbol.
    profile: Option<WireProfile>,
    /// Retained windows, all from the current epoch and at most
    /// `RECEIVE_WINDOW_LIMIT` behind `newest_window`.
    windows: VecDeque<ReceiveWindow>,
    newest_window: u32,
    /// Sequences delivered in the retained windows. A sliding repair can
    /// recover a source whose aligned home is a sibling window, so per-window
    /// dedup alone would emit it twice (TODO-1018).
    delivered_global: HashSet<u64>,
    mem_pool: Arc<MemoryPool>,
    policy: FecRuntimePolicy,
    fountain_seed: u64,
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
        crate::gf_tables::init_tables();
        Self {
            profile: None,
            windows: VecDeque::with_capacity(RECEIVE_WINDOW_LIMIT),
            newest_window: 0,
            delivered_global: HashSet::new(),
            mem_pool,
            policy: FecRuntimePolicy::detect(),
            fountain_seed: DEFAULT_FOUNTAIN_SEED,
            delivery_scratch: Vec::new(),
            pending_recovered: VecDeque::new(),
        }
    }

    #[doc(hidden)]
    pub fn set_fountain_seed(&mut self, seed: u64) {
        if self.fountain_seed == seed {
            return;
        }
        self.fountain_seed = seed;
        self.windows.clear();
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
        self.profile.map(|profile| profile.epoch)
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
        let source_len = if meta.systematic { source_datagram_payload(payload)?.len() } else { 0 };
        let report = WireReceiveReport {
            systematic: meta.systematic,
            source_payload_bytes: source_len,
            wire_bytes: datagram.len(),
            ..WireReceiveReport::default()
        };
        let source = meta.systematic.then_some(WireDelivery::Borrowed {
            seq: meta.sequence,
            start: HEADER_LEN + SOURCE_LENGTH_LEN,
            len: source_len,
        });
        let build = |pool: &Arc<MemoryPool>| {
            if meta.systematic {
                source_packet(pool, meta, payload)
            } else {
                repair_packet(pool, meta, payload)
            }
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
        let build = |_: &Arc<MemoryPool>| source_symbol_packet(meta, symbol, symbol_len);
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
        let report = WireReceiveReport { wire_bytes: frame.len(), ..WireReceiveReport::default() };
        self.admit(meta, report, None, |pool| repair_packet(pool, meta, payload), recovered)
    }

    fn admit(
        &mut self,
        meta: WirePacketMeta,
        mut report: WireReceiveReport,
        source: Option<WireDelivery>,
        build: impl FnOnce(&Arc<MemoryPool>) -> Result<FecPacket, WireError>,
        output: &mut Vec<WireDelivery>,
    ) -> Result<WireReceiveReport, WireError> {
        let current = self.profile.filter(|profile| profile.epoch == meta.profile.epoch);
        if current.is_some_and(|profile| profile != meta.profile) {
            return Err(WireError::EpochProfileMismatch);
        }
        if self.is_stale(meta) {
            // A late source is still valid QUIC data; only its coding context is gone.
            report.admission = WireAdmission::Stale;
            output.extend(source);
            return Ok(tally(report, output));
        }
        let retained = current
            .and_then(|_| self.windows.iter().position(|window| window.window == meta.window));
        if retained
            .is_some_and(|index| self.windows[index].is_duplicate(meta, &self.delivered_global))
        {
            report.admission = WireAdmission::Duplicate;
            return Ok(report);
        }
        let packet = build(&self.mem_pool)?;

        // Only an admitted symbol reaches this point and changes state.
        if current.is_none() {
            self.begin_epoch(meta.profile);
        }
        let index = retained.unwrap_or_else(|| self.open_window(meta));
        if meta.sliding {
            self.seed_sliding_sources(meta, index, output);
        }
        let sibling =
            self.next_window_waiting_for(meta).map(|sibling_index| (sibling_index, packet.clone()));
        self.windows[index].receive(
            meta,
            packet,
            source,
            output,
            &mut self.pending_recovered,
            &mut self.delivered_global,
        );
        if let Some((sibling_index, seed)) = sibling {
            let window = &mut self.windows[sibling_index];
            window.decoder.seed_known_source(seed);
            // The seed can complete a retained equation; drain it now so the
            // recovered source is not stranded until the sibling window sees
            // its next datagram.
            window.drain_decoder_recoveries(
                output,
                &mut self.pending_recovered,
                &mut self.delivered_global,
            );
        }
        Ok(tally(report, output))
    }

    fn is_stale(&self, meta: WirePacketMeta) -> bool {
        let Some(current) = self.profile else {
            return false;
        };
        match current.epoch.wrapping_sub(meta.profile.epoch) {
            0 => self.newest_window.saturating_sub(meta.window) as usize >= RECEIVE_WINDOW_LIMIT,
            behind => behind <= STALE_EPOCH_SPAN,
        }
    }

    /// Sequence numbers restart with every epoch, so no window, delivery mark
    /// or unsent report may outlive it.
    fn begin_epoch(&mut self, profile: WireProfile) {
        self.profile = Some(profile);
        self.windows.clear();
        self.newest_window = 0;
        self.delivered_global.clear();
        self.pending_recovered.clear();
    }

    fn open_window(&mut self, meta: WirePacketMeta) -> usize {
        if meta.window > self.newest_window {
            self.newest_window = meta.window;
            // Sliding coverage reaches back at most one aligned window, so
            // nothing older than the retained windows can be referenced again.
            let oldest = meta.window.saturating_sub(RECEIVE_WINDOW_LIMIT as u32 - 1);
            let horizon = u64::from(oldest) * u64::from(meta.profile.source_count);
            self.windows.retain(|window| window.window >= oldest);
            self.delivered_global.retain(|&seq| seq >= horizon);
        }
        self.windows.push_back(ReceiveWindow::new(
            meta.profile,
            meta.window,
            Arc::clone(&self.mem_pool),
            &self.policy,
            self.fountain_seed,
        ));
        self.windows.len() - 1
    }

    /// TODO-1018: a sliding equation anchored in window `w + 1` can
    /// cover sources of window `w`. When such a source arrives late
    /// (after the repair), that sibling window's decoder needs it so its
    /// retained equation can still solve. Sliding coverage reaches back at
    /// most one aligned window, so `w + 1` is the only possible consumer.
    fn next_window_waiting_for(&self, meta: WirePacketMeta) -> Option<usize> {
        if !meta.systematic {
            return None;
        }
        let next = meta.window.wrapping_add(1);
        self.windows
            .iter()
            .position(|window| window.window == next && window.pending_covers(meta.sequence))
    }

    /// TODO-1018: a sliding equation anchored in this window can cover
    /// lane sources that live in the previous aligned window. Copy the
    /// already-known ones out of the sibling windows' decoders and seed
    /// them into this window's decoder so the equation is solvable.
    /// Bounded: at most `block_source_count` lane positions exist, and
    /// only the pre-window prefix needs seeding.
    fn seed_sliding_sources(
        &mut self,
        meta: WirePacketMeta,
        window_index: usize,
        output: &mut Vec<WireDelivery>,
    ) {
        let cover_start = meta.sliding_cover_start();
        let window_start = window_start(meta);
        if cover_start >= window_start {
            return;
        }
        let depth = usize::from(meta.profile.interleave_depth.max(1));
        for seq in (cover_start..window_start).step_by(depth) {
            if self.windows[window_index].known_source(seq).is_some() {
                continue;
            }
            // Borrowed lookup first (immutable scan over sibling
            // windows), then an owned pooled copy so the seed does not
            // alias decoder state.
            let seed_block = self
                .windows
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != window_index)
                .find_map(|(_, window)| window.known_source(seq))
                .and_then(|bytes| {
                    copy_to_pooled_block(&self.mem_pool, bytes).map(|block| (block, bytes.len()))
                });
            let Some((block, data_len)) = seed_block else {
                continue;
            };
            if let Ok(mut seed) = FecPacket::from_pooled_blocks(
                seq,
                Some(block),
                data_len,
                true,
                None,
                0,
                Arc::clone(&self.mem_pool),
            ) {
                seed.seq = seq;
                self.windows[window_index].decoder.seed_known_source(seed);
            }
        }
        // Seeded sources can complete equations already retained in this
        // window's decoder (e.g. a duplicate sliding repair was
        // suppressed earlier); drain so recoveries are not stranded.
        self.windows[window_index].drain_decoder_recoveries(
            output,
            &mut self.pending_recovered,
            &mut self.delivered_global,
        );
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
            systematic: parsed.meta.systematic,
            wire_bytes: HEADER_LEN + parsed.payload.len(),
            ..WireReceiveReport::default()
        };
        if !parsed.meta.systematic {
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

    #[cfg(test)]
    fn retained_windows(&self) -> usize {
        self.windows.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pool() -> Arc<MemoryPool> {
        Arc::new(MemoryPool::new(64, 8192))
    }

    fn source_packet(id: u64, payload: &[u8], pool: &Arc<MemoryPool>) -> FecPacket {
        let mut data = pool.alloc();
        let data_len = write_source_symbol(payload, &mut data).expect("source symbol");
        let mut packet = FecPacket::new(id, Some(data), data_len, true, None, 0, Arc::clone(pool));
        packet.seq = id;
        packet
    }

    fn protected_datagram(payload: &[u8]) -> Vec<u8> {
        let payload_len = u16::try_from(payload.len()).expect("test datagram length");
        let mut protected = Vec::with_capacity(SOURCE_LENGTH_LEN + payload.len());
        protected.extend_from_slice(&payload_len.to_be_bytes());
        protected.extend_from_slice(payload);
        protected
    }

    fn profile(codec: WireCodec) -> WireProfile {
        WireProfile { epoch: 7, codec, source_count: 64, total_count: 80, interleave_depth: 4 }
    }

    #[test]
    fn seen_repairs_are_bounded_by_profile_repair_capacity() {
        let pool = test_pool();
        let policy = FecRuntimePolicy::detect();
        let profile = profile(WireCodec::Gf8);
        let limit = (profile.total_count - profile.source_count) as usize;
        let mut window = ReceiveWindow::new(profile, 0, pool, &policy, DEFAULT_FOUNTAIN_SEED);

        for ordinal in 0..limit.saturating_mul(3) {
            assert!(window.remember_repair((ordinal as u64, ordinal as u16, 0)));
            assert!(window.seen_repairs.len() <= limit);
            assert!(window.seen_repair_order.len() <= limit);
        }
        assert_eq!(window.seen_repairs.len(), limit);
    }

    #[test]
    fn fountain_admission_binds_global_ids_to_bounded_ordinals() {
        let pool = test_pool();
        let policy = FecRuntimePolicy::detect();
        let profile = WireProfile {
            epoch: 7,
            codec: WireCodec::Fountain,
            source_count: 4,
            total_count: 36,
            interleave_depth: 1,
        };
        let limit = (profile.total_count - profile.source_count) as usize;
        let mut window = ReceiveWindow::new(profile, 0, pool, &policy, DEFAULT_FOUNTAIN_SEED);

        for symbol_id in 0..100_000u64 {
            let meta = WirePacketMeta {
                profile,
                window: 0,
                sequence: symbol_id,
                repair_index: (symbol_id as usize % limit) as u16,
                block_index: 0,
                systematic: false,
                sliding: false,
            };
            if symbol_id < limit as u64 {
                assert!(window.remember_fountain_repair(meta));
            } else {
                assert!(!window.remember_fountain_repair(meta));
            }
        }

        assert_eq!(window.fountain_symbol_ids.len(), limit);
        assert_eq!(window.fountain_repair_ids.iter().flatten().count(), limit);
    }

    #[test]
    fn active_wire_packet_round_trips_without_variable_metadata() {
        let meta = WirePacketMeta {
            profile: profile(WireCodec::Gf8),
            window: 1,
            sequence: 77,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 1,
            systematic: true,
            sliding: false,
        };
        let payload = [0x40, 0x11, 0x22, 0x33];
        let mut wire = [0u8; 128];

        let written = write_packet(meta, &payload, &mut wire).expect("wire packet must encode");
        let parsed = parse_packet(&wire[..written]).expect("wire packet must decode");

        assert_eq!(written, HEADER_LEN + payload.len());
        assert_eq!(parsed.meta, meta);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn source_only_receive_delivers_sources_and_never_retains_repair_state() {
        let pool = test_pool();
        let receiver = WireFecReceiver::new(pool);
        let wire_profile = profile(WireCodec::Gf8);
        let mut wire = [0u8; 256];
        let mut output = Vec::new();
        let source_payload = protected_datagram(&[0x40, 0x11, 0x22, 0x33]);
        let source_meta = WirePacketMeta {
            profile: wire_profile,
            window: 1,
            sequence: 64,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let source_len =
            write_packet(source_meta, &source_payload, &mut wire).expect("source wire");

        let source_report = receiver
            .receive_source_only(&wire[..source_len], &mut output)
            .expect("source-only receive");
        assert!(source_report.systematic);
        assert_eq!(source_report.decoded_packets, 1);
        assert_eq!(output.len(), 1);
        assert_eq!(output[0].payload_slice(), Some(&[0x40, 0x11, 0x22, 0x33][..]));
        assert_eq!(receiver.retained_windows(), 0);

        let repair_meta =
            WirePacketMeta { systematic: false, sequence: 124, repair_index: 0, ..source_meta };
        let repair_len = write_packet(repair_meta, &[7; 16], &mut wire).expect("repair wire");
        let repair_report =
            receiver.receive_source_only(&wire[..repair_len], &mut output).expect("repair discard");
        assert!(!repair_report.systematic);
        assert!(output.is_empty());
        assert_eq!(receiver.retained_windows(), 0);
    }

    #[test]
    fn source_only_receive_rejects_payload_larger_than_pool_block() {
        let pool = Arc::new(MemoryPool::new(2, 32));
        let receiver = WireFecReceiver::new(Arc::clone(&pool));
        let profile = WireProfile {
            epoch: 1,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let payload = protected_datagram(&vec![0xA5; pool.block_size() + 1]);
        let meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: 0,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let mut datagram = vec![0u8; HEADER_LEN + payload.len()];
        let written = write_packet(meta, &payload, &mut datagram).expect("source wire");
        let mut output = Vec::new();
        assert_eq!(
            receiver.receive_source_only(&datagram[..written], &mut output),
            Err(WireError::ResourceExhausted)
        );
        assert!(output.is_empty());
    }

    #[test]
    fn source_length_survives_zero_padded_recovery_symbol() {
        let payload = [0x40, 0xAA, 0xBB];
        let mut symbol = [0u8; 32];
        let written = write_source_symbol(&payload, &mut symbol).expect("symbol must encode");

        assert_eq!(written, SOURCE_LENGTH_LEN + payload.len());
        assert_eq!(source_symbol_payload(&symbol).expect("symbol must decode"), payload);
    }

    #[test]
    fn malformed_metadata_fails_closed() {
        let meta = WirePacketMeta {
            profile: profile(WireCodec::Gf8),
            window: 0,
            sequence: 8,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let mut wire = [0u8; 64];
        let written = write_packet(meta, &[1, 2, 3], &mut wire).expect("wire packet must encode");

        wire[5] = 0;
        assert_eq!(parse_packet(&wire[..written]), Err(WireError::InvalidInterleaveDepth));
    }

    #[test]
    fn profile_limits_bound_decoder_memory_before_allocation() {
        let oversized_source = WireProfile {
            epoch: 1,
            codec: WireCodec::Gf16,
            source_count: MAX_SOURCE_COUNT + 1,
            total_count: MAX_SOURCE_COUNT + 2,
            interleave_depth: 1,
        };
        let oversized_total = WireProfile {
            epoch: 1,
            codec: WireCodec::Fountain,
            source_count: 4,
            total_count: MAX_TOTAL_COUNT + 1,
            interleave_depth: 1,
        };

        assert_eq!(oversized_source.validate(), Err(WireError::InvalidSourceCount));
        assert_eq!(oversized_total.validate(), Err(WireError::InvalidTotalCount));
    }

    #[test]
    fn oversized_repair_fails_before_dedup_state_changes() {
        let pool = Arc::new(MemoryPool::new(8, 2048));
        let before = pool.accounting_snapshot();
        let oversized_payload_len = pool.block_size() + 1;
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let meta = WirePacketMeta {
            profile: WireProfile {
                epoch: 1,
                codec: WireCodec::Gf8,
                source_count: 64,
                total_count: 65,
                interleave_depth: 1,
            },
            window: 0,
            sequence: 63,
            repair_index: 0,
            block_index: 0,
            systematic: false,
            sliding: false,
        };
        let payload = vec![0xA5; oversized_payload_len];
        let mut datagram = vec![0; HEADER_LEN + payload.len()];
        let written = write_packet(meta, &payload, &mut datagram).expect("wire packet must encode");
        let mut output = Vec::new();

        assert_eq!(
            receiver.receive(&datagram[..written], &mut output),
            Err(WireError::ResourceExhausted)
        );
        assert_eq!(
            receiver.receive(&datagram[..written], &mut output),
            Err(WireError::ResourceExhausted),
            "failed repairs must not poison duplicate suppression"
        );
        assert_eq!(pool.accounting_snapshot(), before);
    }

    #[test]
    fn codec_cascade_reserves_fountain_for_rescue_mode() {
        assert_eq!(codec_for_mode(FecMode::Light, 12), Ok(WireCodec::Gf4));
        assert_eq!(codec_for_mode(FecMode::Light, 16), Ok(WireCodec::Gf8));
        assert_eq!(codec_for_mode(FecMode::Normal, 64), Ok(WireCodec::Gf8));
        assert_eq!(codec_for_mode(FecMode::Strong, 128), Ok(WireCodec::Gf8));
        assert_eq!(codec_for_mode(FecMode::Extreme, 128), Ok(WireCodec::Gf8));
        assert_eq!(codec_for_mode(FecMode::Ultra, 256), Ok(WireCodec::Gf16));
        assert_eq!(codec_for_mode(FecMode::Fountain, 2048), Ok(WireCodec::Fountain));
        assert_eq!(codec_for_mode(FecMode::Zero, 0), Err(WireError::ZeroModeMustRemainRaw));
    }

    #[test]
    fn direct_wire_helpers_reject_invalid_dimensions_and_ordinals() {
        let invalid_profile = WireProfile {
            epoch: 1,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 8,
            interleave_depth: 0,
        };
        assert_eq!(
            invalid_profile.try_block_source_count(),
            Err(WireError::InvalidInterleaveDepth)
        );
        assert_eq!(invalid_profile.block_source_count(), 0);
        assert_eq!(WireCodec::Gf8.coefficient_len(0), Err(WireError::InvalidSourceCount));
        assert_eq!(
            WireCodec::Gf16.coefficient_len(MAX_SOURCE_COUNT + 1),
            Err(WireError::InvalidSourceCount)
        );
        assert_eq!(codec_for_mode(FecMode::Normal, 0), Err(WireError::InvalidSourceCount));

        let mut coefficients = [0u8; 8];
        assert_eq!(
            WireCodec::Gf16.write_repair_coefficients(
                4,
                SYSTEMATIC_REPAIR_INDEX,
                &mut coefficients
            ),
            Err(WireError::InvalidRepairMetadata)
        );
        assert_eq!(
            WireCodec::Gf16.write_repair_coefficients(4, u16::MAX - 1, &mut coefficients),
            Err(WireError::InvalidRepairMetadata)
        );
    }

    #[test]
    fn block_coefficients_are_reconstructed_from_compact_metadata() {
        let mut coefficients = [0u8; 32];

        let gf4_len = WireCodec::Gf4
            .write_repair_coefficients(4, 2, &mut coefficients)
            .expect("GF4 coefficients must derive");
        assert_eq!(&coefficients[..gf4_len], &[4, 7, 10, 13]);

        let gf8_len = WireCodec::Gf8
            .write_repair_coefficients(4, 2, &mut coefficients)
            .expect("GF8 coefficients must derive");
        let expected_gf8 = (0..4)
            .map(|source_index| crate::gf_tables::gf_inv8(source_index ^ 6))
            .collect::<Vec<_>>();
        assert_eq!(&coefficients[..gf8_len], expected_gf8);

        let gf16_len = WireCodec::Gf16
            .write_repair_coefficients(4, 2, &mut coefficients)
            .expect("GF16 coefficients must derive");
        let expected_gf16 = (0..4u16)
            .flat_map(|source_index| crate::gf_tables::gf16_inv(source_index ^ 6).to_be_bytes())
            .collect::<Vec<_>>();
        assert_eq!(&coefficients[..gf16_len], expected_gf16);
    }

    #[test]
    fn gf4_product_row_uses_every_nonzero_field_element_once() {
        let mut coefficients = [0u8; 15];
        let written = WireCodec::Gf4
            .write_repair_coefficients(15, 0, &mut coefficients)
            .expect("GF4 product row");
        let mut sorted = coefficients;
        sorted.sort_unstable();

        assert_eq!(written, 15);
        assert_eq!(sorted, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    }

    #[test]
    fn configured_mtu_reservation_covers_both_repair_length_symbols() {
        let outer_mtu = 1200usize;
        let max_inner_quic = outer_mtu - MAX_DATAGRAM_OVERHEAD;
        let max_repair_payload = max_inner_quic + (2 * SOURCE_LENGTH_LEN);

        assert_eq!(HEADER_LEN + max_repair_payload, outer_mtu);
    }

    #[test]
    fn receiver_recovers_exact_variable_length_source_without_wire_coefficients() {
        let pool = test_pool();
        let sources = [vec![0x10; 31], vec![0x20; 47], vec![0x30; 63], vec![0x40; 79]];
        let protected_sources = sources.each_ref().map(|source| protected_datagram(source));
        let mut encoder = crate::Encoder8::new(4, 6);
        for (id, _) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, &protected_sources[id], &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("repair packet must encode");
        let profile = WireProfile {
            epoch: 11,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();
        let mut recovered = None;

        for source_id in [0usize, 2, 3] {
            let meta = WirePacketMeta {
                profile,
                window: 0,
                sequence: source_id as u64,
                repair_index: SYSTEMATIC_REPAIR_INDEX,
                block_index: 0,
                systematic: true,
                sliding: false,
            };
            let written =
                write_packet(meta, &protected_sources[source_id], &mut wire).expect("source wire");
            receiver.receive(&wire[..written], &mut decoded).expect("source receive");
        }

        let repair_meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: repair.id,
            repair_index: 0,
            block_index: 0,
            systematic: false,
            sliding: false,
        };
        let repair_payload = repair.payload_slice().expect("repair payload");
        let written = write_packet(repair_meta, repair_payload, &mut wire).expect("repair wire");
        let report = receiver.receive(&wire[..written], &mut decoded).expect("repair receive");
        for packet in decoded {
            if packet.id == 1 {
                recovered = packet.payload_slice().map(<[u8]>::to_vec);
            }
        }

        assert_eq!(recovered, Some(sources[1].clone()));
        assert!(!report.systematic);
        assert_eq!(report.wire_bytes, written);
        assert_eq!(report.decoded_packets, 1);
        assert_eq!(report.recovered_packets, 1);
        assert_eq!(report.recovered_payload_bytes, sources[1].len());
    }

    #[test]
    fn receiver_queues_recovered_ids_for_repair_ack_report() {
        let pool = test_pool();
        let sources = [vec![0x10; 31], vec![0x20; 47], vec![0x30; 63], vec![0x40; 79]];
        let protected_sources = sources.each_ref().map(|source| protected_datagram(source));
        let mut encoder = crate::Encoder8::new(4, 6);
        for (id, _) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, &protected_sources[id], &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("repair packet");
        let profile = WireProfile {
            epoch: 11,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();
        assert!(!receiver.has_pending_recovered());
        assert_eq!(receiver.last_rx_epoch(), None);

        for source_id in [0usize, 2, 3] {
            let meta = WirePacketMeta {
                profile,
                window: 0,
                sequence: source_id as u64,
                repair_index: SYSTEMATIC_REPAIR_INDEX,
                block_index: 0,
                systematic: true,
                sliding: false,
            };
            let written =
                write_packet(meta, &protected_sources[source_id], &mut wire).expect("source wire");
            receiver.receive(&wire[..written], &mut decoded).expect("source receive");
        }
        // Delivered-but-unrecovered sources are not reported.
        assert!(!receiver.has_pending_recovered());
        assert_eq!(receiver.last_rx_epoch(), Some(11));

        let repair_meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: repair.id,
            repair_index: 0,
            block_index: 0,
            systematic: false,
            sliding: false,
        };
        let repair_payload = repair.payload_slice().expect("repair payload");
        let written = write_packet(repair_meta, repair_payload, &mut wire).expect("repair wire");
        receiver.receive(&wire[..written], &mut decoded).expect("repair receive");

        assert!(receiver.has_pending_recovered());
        let mut entries = [RepairAckEntry::default(); 4];
        let count = receiver.drain_recovered(&mut entries);
        assert_eq!(count, 1);
        assert_eq!(entries[0].id, 1);
        assert_eq!(entries[0].payload_len as usize, sources[1].len());
        assert!(!receiver.has_pending_recovered());
        // The drain consumed the report: a second drain returns nothing.
        assert_eq!(receiver.drain_recovered(&mut entries), 0);
    }

    #[test]
    fn receiver_report_counts_accepted_source_once_and_duplicate_as_no_output() {
        let pool = test_pool();
        let mut receiver = WireFecReceiver::new(pool);
        let profile = WireProfile {
            epoch: 30,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: 0,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let payload = [0x40, 0x11, 0x22, 0x33];
        let protected_payload = protected_datagram(&payload);
        let mut wire = [0u8; 128];
        let written = write_packet(meta, &protected_payload, &mut wire).expect("source wire");
        let mut decoded = Vec::new();

        let first = receiver.receive(&wire[..written], &mut decoded).expect("first source");
        assert_eq!(
            first,
            WireReceiveReport {
                admission: WireAdmission::Accepted,
                systematic: true,
                source_payload_bytes: payload.len(),
                wire_bytes: written,
                decoded_packets: 1,
                recovered_packets: 0,
                recovered_payload_bytes: 0,
            }
        );
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].payload_slice(), Some(&payload[..]));

        let duplicate = receiver.receive(&wire[..written], &mut decoded).expect("duplicate source");
        assert_eq!(duplicate.decoded_packets, 0);
        assert_eq!(duplicate.recovered_packets, 0);
        assert!(decoded.is_empty());
    }

    #[test]
    fn receiver_rejects_systematic_datagram_with_invalid_inner_length() {
        let pool = test_pool();
        let profile = WireProfile {
            epoch: 31,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: 0,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let mut wire = [0u8; 128];
        let written =
            write_packet(meta, &[0, 5, 0x40], &mut wire).expect("source wire must encode");
        let mut receiver = WireFecReceiver::new(pool);
        let mut decoded = Vec::new();

        assert_eq!(
            receiver.receive(&wire[..written], &mut decoded),
            Err(WireError::InvalidSourceDatagramLength)
        );
        assert!(decoded.is_empty());
    }

    #[test]
    fn gf4_receiver_recovers_exact_source_from_compact_repair_metadata() {
        let pool = test_pool();
        let sources = [vec![0x11; 31], vec![0x22; 47], vec![0x33; 63], vec![0x44; 79]];
        let protected_sources = sources.each_ref().map(|source| protected_datagram(source));
        let mut encoder = crate::Encoder4::new(4, 6);
        for (id, _) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, &protected_sources[id], &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("GF4 repair");
        let profile = WireProfile {
            epoch: 12,
            codec: WireCodec::Gf4,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();

        for source_id in [0usize, 2, 3] {
            let meta = WirePacketMeta {
                profile,
                window: 0,
                sequence: source_id as u64,
                repair_index: SYSTEMATIC_REPAIR_INDEX,
                block_index: 0,
                systematic: true,
                sliding: false,
            };
            let written =
                write_packet(meta, &protected_sources[source_id], &mut wire).expect("source wire");
            receiver.receive(&wire[..written], &mut decoded).expect("source receive");
        }

        let repair_meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: repair.id,
            repair_index: 0,
            block_index: 0,
            systematic: false,
            sliding: false,
        };
        let written =
            write_packet(repair_meta, repair.payload_slice().expect("repair payload"), &mut wire)
                .expect("repair wire");
        receiver.receive(&wire[..written], &mut decoded).expect("repair receive");
        let recovered = decoded
            .iter()
            .find(|packet| packet.id == 1)
            .and_then(FecPacket::payload_slice)
            .map(<[u8]>::to_vec);

        assert_eq!(recovered, Some(sources[1].clone()));
    }

    #[test]
    fn streaming_repair_maps_partial_window_coefficients_to_exact_source_ids() {
        let pool = test_pool();
        let sources = [vec![0x10; 31], vec![0x20; 47]];
        let protected_sources = sources.each_ref().map(|source| protected_datagram(source));
        let mut encoder = crate::Encoder8::new(4, 8);
        for (id, _) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, &protected_sources[id], &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("streaming repair");
        let profile = WireProfile {
            epoch: 12,
            codec: WireCodec::StreamingGf8,
            source_count: 4,
            total_count: 8,
            interleave_depth: 1,
        };
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();

        let source_meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: 0,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let written =
            write_packet(source_meta, &protected_sources[0], &mut wire).expect("source wire");
        receiver.receive(&wire[..written], &mut decoded).expect("source receive");

        let repair_meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: repair.id,
            repair_index: 0,
            block_index: 0,
            systematic: false,
            sliding: false,
        };
        let written =
            write_packet(repair_meta, repair.payload_slice().expect("repair payload"), &mut wire)
                .expect("repair wire");
        receiver.receive(&wire[..written], &mut decoded).expect("repair receive");
        let recovered = decoded
            .iter()
            .find(|packet| packet.id == 1)
            .and_then(FecPacket::payload_slice)
            .map(<[u8]>::to_vec);

        assert_eq!(recovered, Some(sources[1].clone()));
    }

    #[test]
    fn gf16_recovery_preserves_odd_final_source_byte() {
        let pool = test_pool();
        let sources = [vec![0x51; 30], vec![0x62; 47], vec![0x73; 62], vec![0x84; 78]];
        let protected_sources = sources.each_ref().map(|source| protected_datagram(source));
        let mut encoder = crate::Encoder16::new(4, 6);
        for (id, _) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, &protected_sources[id], &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("GF16 repair");
        let profile = WireProfile {
            epoch: 13,
            codec: WireCodec::Gf16,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();

        for source_id in [0usize, 2, 3] {
            let meta = WirePacketMeta {
                profile,
                window: 0,
                sequence: source_id as u64,
                repair_index: SYSTEMATIC_REPAIR_INDEX,
                block_index: 0,
                systematic: true,
                sliding: false,
            };
            let written =
                write_packet(meta, &protected_sources[source_id], &mut wire).expect("source wire");
            receiver.receive(&wire[..written], &mut decoded).expect("source receive");
        }

        let repair_meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: repair.id,
            repair_index: 0,
            block_index: 0,
            systematic: false,
            sliding: false,
        };
        let written =
            write_packet(repair_meta, repair.payload_slice().expect("repair payload"), &mut wire)
                .expect("repair wire");
        receiver.receive(&wire[..written], &mut decoded).expect("repair receive");
        let recovered = decoded
            .iter()
            .find(|packet| packet.id == 1)
            .and_then(FecPacket::payload_slice)
            .map(<[u8]>::to_vec);

        assert_eq!(recovered, Some(sources[1].clone()));
        assert_eq!(recovered.as_ref().and_then(|payload| payload.last()), Some(&0x62));
    }

    #[test]
    fn gf16_decoder_recovers_odd_source_symbol_prefix() {
        let pool = test_pool();
        let sources = [vec![0x51; 30], vec![0x62; 47], vec![0x73; 62], vec![0x84; 78]];
        let mut encoder = crate::Encoder16::new(4, 6);
        for (id, payload) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, payload, &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("GF16 repair");
        let mut decoder = crate::Decoder16::new(4, Arc::clone(&pool));
        for source_id in [0usize, 2, 3] {
            decoder.take_packet(source_packet(source_id as u64, &sources[source_id], &pool));
        }
        decoder.take_packet(repair);
        let decoded = decoder.get_result().expect("GF16 window must decode");
        let recovered = decoded
            .iter()
            .find(|packet| packet.id == 1)
            .and_then(FecPacket::payload_slice)
            .expect("missing source must decode");

        assert_eq!(source_symbol_payload(recovered), Ok(sources[1].as_slice()));
    }

    #[test]
    fn receiver_bounds_late_epoch_and_window_state() {
        let pool = test_pool();
        let profile = WireProfile {
            epoch: 3,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let mut receiver = WireFecReceiver::new(pool);
        let mut wire = [0u8; 64];
        let mut decoded = Vec::new();

        for window in 0..8u32 {
            let meta = WirePacketMeta {
                profile,
                window,
                sequence: window as u64 * profile.source_count as u64,
                repair_index: SYSTEMATIC_REPAIR_INDEX,
                block_index: 0,
                systematic: true,
                sliding: false,
            };
            let payload = protected_datagram(&[window as u8]);
            let written = write_packet(meta, &payload, &mut wire).expect("source wire");
            receiver.receive(&wire[..written], &mut decoded).expect("source receive");
        }

        assert_eq!(receiver.retained_windows(), RECEIVE_WINDOW_LIMIT);
    }

    #[test]
    fn receiver_rejects_profile_mutation_inside_retained_epoch() {
        let pool = test_pool();
        let first_profile = WireProfile {
            epoch: 21,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let mutated_profile = WireProfile { total_count: 7, ..first_profile };
        let mut receiver = WireFecReceiver::new(pool);
        let mut wire = [0u8; 64];
        let mut decoded = Vec::new();
        let first_meta = WirePacketMeta {
            profile: first_profile,
            window: 0,
            sequence: 0,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let first_payload = protected_datagram(&[1]);
        let written =
            write_packet(first_meta, &first_payload, &mut wire).expect("first source wire");
        receiver.receive(&wire[..written], &mut decoded).expect("first source receive");

        let mutated_meta = WirePacketMeta { profile: mutated_profile, ..first_meta };
        let mutated_payload = protected_datagram(&[2]);
        let written =
            write_packet(mutated_meta, &mutated_payload, &mut wire).expect("mutated source wire");

        assert_eq!(
            receiver.receive(&wire[..written], &mut decoded),
            Err(WireError::EpochProfileMismatch)
        );
    }

    #[test]
    fn fountain_rescue_recovers_multiple_losses_from_seed_only() {
        let pool = test_pool();
        let sources = [vec![0x11; 37], vec![0x22; 53], vec![0x33; 71], vec![0x44; 89]];
        let protected_sources = sources.each_ref().map(|source| protected_datagram(source));
        let mut encoder = crate::EncoderVariant::new(FecMode::Fountain, 4, 20);
        for (id, _) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, &protected_sources[id], &pool));
        }
        let profile = WireProfile {
            epoch: 12,
            codec: WireCodec::Fountain,
            source_count: 4,
            total_count: 36,
            interleave_depth: 1,
        };
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();
        let mut recovered = std::collections::HashMap::new();

        for source_id in [0usize, 2] {
            let meta = WirePacketMeta {
                profile,
                window: 0,
                sequence: source_id as u64,
                repair_index: SYSTEMATIC_REPAIR_INDEX,
                block_index: 0,
                systematic: true,
                sliding: false,
            };
            let written =
                write_packet(meta, &protected_sources[source_id], &mut wire).expect("source wire");
            receiver.receive(&wire[..written], &mut decoded).expect("source receive");
        }

        for repair_index in 0..32u16 {
            let repair = encoder
                .generate_repair_packet(repair_index as usize, &pool)
                .expect("fountain repair");
            let payload = repair.payload_slice().expect("repair payload");
            assert!(
                payload.len()
                    <= protected_sources.iter().map(Vec::len).max().unwrap() + SOURCE_LENGTH_LEN
            );
            let meta = WirePacketMeta {
                profile,
                window: 0,
                sequence: repair.id,
                repair_index,
                block_index: 0,
                systematic: false,
                sliding: false,
            };
            let written = write_packet(meta, payload, &mut wire).expect("repair wire");
            receiver.receive(&wire[..written], &mut decoded).expect("repair receive");
            for packet in decoded.drain(..) {
                if let Some(payload) = packet.payload_slice() {
                    recovered.insert(packet.id, payload.to_vec());
                }
            }
            if recovered.contains_key(&1) && recovered.contains_key(&3) {
                break;
            }
        }

        assert_eq!(recovered.get(&1), Some(&sources[1]));
        assert_eq!(recovered.get(&3), Some(&sources[3]));
    }

    #[test]
    fn fountain_recovers_every_single_loss_of_a_window() {
        let pool = test_pool();
        let profile = WireProfile {
            epoch: 1,
            codec: WireCodec::Fountain,
            source_count: 8,
            total_count: 44,
            interleave_depth: 1,
        };
        let sources: Vec<Vec<u8>> =
            (0..8u8).map(|i| vec![i + 1; 700 - usize::from(i % 5)]).collect();
        for lost in 0..8u64 {
            let mut encoder = crate::EncoderVariant::new(FecMode::Fountain, 8, 40);
            let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
            let mut wire = vec![0u8; 2048];
            let mut decoded = Vec::new();
            for (id, source) in sources.iter().enumerate() {
                let protected = protected_datagram(source);
                encoder.take_packet(source_packet(id as u64, &protected, &pool));
                if id as u64 != lost {
                    let meta = wire_source_meta(profile, id as u64, 0);
                    deliver_source(&mut receiver, meta, &protected, &mut wire, &mut decoded);
                }
            }
            for repair_index in 0..32u16 {
                let repair = encoder
                    .generate_repair_packet(usize::from(repair_index), &pool)
                    .expect("repair");
                let meta = WirePacketMeta {
                    sequence: repair.id,
                    repair_index,
                    systematic: false,
                    ..wire_source_meta(profile, 0, 0)
                };
                let written =
                    write_packet(meta, repair.payload_slice().expect("payload"), &mut wire)
                        .expect("repair wire");
                let mut out = Vec::new();
                receiver.receive(&wire[..written], &mut out).expect("repair receive");
                decoded.append(&mut out);
            }
            let recovered = decoded.iter().find(|packet| packet.id == lost);
            assert_eq!(
                recovered.and_then(FecPacket::payload_slice),
                Some(&sources[lost as usize][..]),
                "source {lost}"
            );
        }
    }

    #[test]
    fn borrowed_systematic_delivery_slices_wire_datagram_in_place() {
        let pool = test_pool();
        let mut receiver = WireFecReceiver::new(pool);
        let payload = [0x40u8, 0x11, 0x22, 0x33, 0x44];
        let protected = protected_datagram(&payload);
        let meta = WirePacketMeta {
            profile: WireProfile {
                epoch: 40,
                codec: WireCodec::Gf8,
                source_count: 4,
                total_count: 6,
                interleave_depth: 1,
            },
            window: 0,
            sequence: 3,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let mut wire = vec![0u8; 128];
        let written = write_packet(meta, &protected, &mut wire).expect("source wire");

        let mut deliveries = Vec::new();
        let report = receiver
            .receive_borrowed(&wire[..written], &mut deliveries)
            .expect("borrowed source receive");
        assert_eq!(report.decoded_packets, 1);
        assert_eq!(deliveries.len(), 1);
        match deliveries[0] {
            WireDelivery::Borrowed { seq, start, len } => {
                assert_eq!(seq, 3);
                assert_eq!(start, HEADER_LEN + SOURCE_LENGTH_LEN);
                assert_eq!(len, payload.len());
                assert_eq!(&wire[start..start + len], &payload);
            }
            WireDelivery::Owned(_) => panic!("systematic delivery must be borrowed"),
        }
    }

    #[test]
    fn borrowed_duplicate_source_emits_no_delivery() {
        let pool = test_pool();
        let mut receiver = WireFecReceiver::new(pool);
        let protected = protected_datagram(&[0x51; 16]);
        let meta = WirePacketMeta {
            profile: WireProfile {
                epoch: 41,
                codec: WireCodec::Gf8,
                source_count: 4,
                total_count: 6,
                interleave_depth: 1,
            },
            window: 0,
            sequence: 3,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let mut wire = vec![0u8; 128];
        let written = write_packet(meta, &protected, &mut wire).expect("source wire");
        let mut deliveries = Vec::new();

        receiver.receive_borrowed(&wire[..written], &mut deliveries).expect("first source");
        assert_eq!(deliveries.len(), 1);
        receiver.receive_borrowed(&wire[..written], &mut deliveries).expect("duplicate source");
        assert!(deliveries.is_empty(), "duplicate must be suppressed");
    }

    #[test]
    fn borrowed_repair_recovers_missing_source_as_owned() {
        let pool = test_pool();
        let sources = [vec![0x51; 30], vec![0x62; 47], vec![0x73; 62], vec![0x84; 78]];
        let protected_sources = sources.each_ref().map(|source| protected_datagram(source));
        let mut encoder = crate::Encoder16::new(4, 6);
        for (id, _) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, &protected_sources[id], &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("GF16 repair");
        let profile = WireProfile {
            epoch: 13,
            codec: WireCodec::Gf16,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut deliveries = Vec::new();

        for source_id in [0usize, 2, 3] {
            let meta = WirePacketMeta {
                profile,
                window: 0,
                sequence: source_id as u64,
                repair_index: SYSTEMATIC_REPAIR_INDEX,
                block_index: 0,
                systematic: true,
                sliding: false,
            };
            let written =
                write_packet(meta, &protected_sources[source_id], &mut wire).expect("source wire");
            receiver.receive_borrowed(&wire[..written], &mut deliveries).expect("source receive");
        }

        let repair_meta = WirePacketMeta {
            profile,
            window: 0,
            sequence: repair.id,
            repair_index: 0,
            block_index: 0,
            systematic: false,
            sliding: false,
        };
        let written =
            write_packet(repair_meta, repair.payload_slice().expect("repair payload"), &mut wire)
                .expect("repair wire");
        receiver.receive_borrowed(&wire[..written], &mut deliveries).expect("repair receive");

        let recovered = deliveries.iter().find_map(|delivery| match delivery {
            WireDelivery::Owned(packet) => {
                packet.payload_slice().map(|payload| (packet.id, payload.to_vec()))
            }
            WireDelivery::Borrowed { .. } => None,
        });
        assert_eq!(recovered, Some((1u64, sources[1].clone())));
        assert!(
            deliveries
                .iter()
                .all(|delivery| !matches!(delivery, WireDelivery::Borrowed { seq: 1, .. })),
            "recovered source must arrive owned, not as a range into the repair datagram"
        );
    }

    #[test]
    fn source_only_borrowed_reports_payload_range() {
        let pool = test_pool();
        let receiver = WireFecReceiver::new(pool);
        let payload = [0x77u8; 33];
        let protected = protected_datagram(&payload);
        let meta = WirePacketMeta {
            profile: WireProfile {
                epoch: 42,
                codec: WireCodec::Gf8,
                source_count: 4,
                total_count: 6,
                interleave_depth: 1,
            },
            window: 2,
            sequence: 10,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let mut wire = vec![0u8; 128];
        let written = write_packet(meta, &protected, &mut wire).expect("source wire");

        let mut deliveries = Vec::new();
        let report = receiver
            .receive_source_only_borrowed(&wire[..written], &mut deliveries)
            .expect("source-only borrowed receive");
        assert_eq!(report.decoded_packets, 1);
        match deliveries.as_slice() {
            [WireDelivery::Borrowed { seq, start, len }] => {
                assert_eq!(*seq, 10);
                assert_eq!(&wire[*start..*start + *len], &payload);
            }
            _ => panic!("source-only systematic delivery must be borrowed"),
        }
    }

    #[test]
    fn owned_receive_wrapper_materializes_borrowed_ranges() {
        let pool = test_pool();
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let payload = [0x19u8; 24];
        let protected = protected_datagram(&payload);
        let meta = WirePacketMeta {
            profile: WireProfile {
                epoch: 43,
                codec: WireCodec::Gf8,
                source_count: 4,
                total_count: 6,
                interleave_depth: 1,
            },
            window: 0,
            sequence: 2,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 0,
            systematic: true,
            sliding: false,
        };
        let mut wire = vec![0u8; 128];
        let written = write_packet(meta, &protected, &mut wire).expect("source wire");

        let mut decoded = Vec::new();
        receiver.receive(&wire[..written], &mut decoded).expect("owned receive");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].id, 2);
        assert_eq!(decoded[0].payload_slice(), Some(&payload[..]));
    }

    #[test]
    fn new_epoch_delivers_sources_that_reuse_old_sequence_numbers() {
        let mut receiver = WireFecReceiver::new(test_pool());
        let first = WireProfile {
            epoch: 5,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        };
        let mut wire = [0u8; 64];
        for (profile, byte) in [(first, 1u8), (WireProfile { epoch: 6, ..first }, 2)] {
            let mut decoded = Vec::new();
            let source = protected_datagram(&[byte]);
            deliver_source(
                &mut receiver,
                wire_source_meta(profile, 0, 0),
                &source,
                &mut wire,
                &mut decoded,
            );
            assert_eq!(decoded.len(), 1, "epoch {} source 0 must be delivered", profile.epoch);
            assert_eq!(decoded[0].payload_slice(), Some(&[byte][..]));
        }
    }

    /// Everything a rejected symbol must leave untouched.
    fn receive_state(
        receiver: &WireFecReceiver,
    ) -> (Option<WireProfile>, Vec<u32>, u32, Vec<u64>, usize) {
        let mut delivered: Vec<u64> = receiver.delivered_global.iter().copied().collect();
        delivered.sort_unstable();
        (
            receiver.profile,
            receiver.windows.iter().map(|window| window.window).collect(),
            receiver.newest_window,
            delivered,
            receiver.pending_recovered.len(),
        )
    }

    fn epoch_profile(epoch: u32) -> WireProfile {
        WireProfile {
            epoch,
            codec: WireCodec::Gf8,
            source_count: 4,
            total_count: 6,
            interleave_depth: 1,
        }
    }

    fn receive_source_byte(
        receiver: &mut WireFecReceiver,
        profile: WireProfile,
        sequence: u64,
        byte: u8,
    ) -> (WireAdmission, usize) {
        let mut wire = [0u8; 64];
        let window = (sequence / u64::from(profile.source_count)) as u32;
        let meta = wire_source_meta(profile, sequence, window);
        let written = write_packet(meta, &protected_datagram(&[byte]), &mut wire).expect("source");
        let mut decoded = Vec::new();
        let report = receiver.receive(&wire[..written], &mut decoded).expect("valid source");
        (report.admission, decoded.len())
    }

    #[test]
    fn rejected_symbols_change_no_receive_state() {
        let pool = Arc::new(MemoryPool::new(8, 2048));
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let current = epoch_profile(7);
        assert_eq!(receive_source_byte(&mut receiver, current, 0, 1), (WireAdmission::Accepted, 1));
        let before = receive_state(&receiver);
        let blocks = pool.accounting_snapshot();

        let next = epoch_profile(8);
        let mut wire = vec![0u8; 8192];
        let mut decoded = Vec::new();
        // New epoch, valid header, wrong inner length.
        let written = write_packet(wire_source_meta(next, 0, 0), &[0, 5, 0x40], &mut wire)
            .expect("malformed source wire");
        assert_eq!(
            receiver.receive(&wire[..written], &mut decoded),
            Err(WireError::InvalidSourceDatagramLength)
        );
        // Current epoch with another profile.
        let mismatch = WireProfile { total_count: 7, ..current };
        let written =
            write_packet(wire_source_meta(mismatch, 1, 0), &protected_datagram(&[2]), &mut wire)
                .expect("mismatched source wire");
        assert_eq!(
            receiver.receive(&wire[..written], &mut decoded),
            Err(WireError::EpochProfileMismatch)
        );
        // New epoch and new window, but no pool block can hold the symbol.
        let oversized = WirePacketMeta {
            sequence: 7,
            window: 1,
            repair_index: 0,
            systematic: false,
            ..wire_source_meta(next, 0, 0)
        };
        let written = write_packet(oversized, &vec![1; pool.block_size() + 1], &mut wire)
            .expect("oversized repair wire");
        assert_eq!(
            receiver.receive(&wire[..written], &mut decoded),
            Err(WireError::ResourceExhausted)
        );

        assert_eq!(receive_state(&receiver), before);
        assert_eq!(pool.accounting_snapshot(), blocks);
        assert_eq!(receive_source_byte(&mut receiver, current, 1, 2), (WireAdmission::Accepted, 1));
        assert_eq!(receive_source_byte(&mut receiver, next, 0, 3), (WireAdmission::Accepted, 1));
        assert_eq!(receiver.last_rx_epoch(), Some(8));
    }

    #[test]
    fn stale_symbols_keep_the_epoch_but_late_sources_reach_quic() {
        let mut receiver = WireFecReceiver::new(test_pool());
        assert_eq!(
            receive_source_byte(&mut receiver, epoch_profile(4), 0, 1),
            (WireAdmission::Accepted, 1)
        );
        assert_eq!(
            receive_source_byte(&mut receiver, epoch_profile(5), 0, 2),
            (WireAdmission::Accepted, 1)
        );
        let before = receive_state(&receiver);
        assert_eq!(
            receive_source_byte(&mut receiver, epoch_profile(4), 1, 3),
            (WireAdmission::Stale, 1)
        );
        assert_eq!(receive_state(&receiver), before);
        assert_eq!(
            receive_source_byte(&mut receiver, epoch_profile(5), 0, 2),
            (WireAdmission::Duplicate, 0)
        );
    }

    #[test]
    fn epoch_wrap_and_forward_jumps_never_disable_the_receiver() {
        let mut receiver = WireFecReceiver::new(test_pool());
        // The sender wraps from the maximum to epoch 1.
        for epoch in [u32::MAX - 1, u32::MAX, 1, 2, 2 + 900_000_000, 3, 4] {
            assert_eq!(
                receive_source_byte(&mut receiver, epoch_profile(epoch), 0, 9),
                (WireAdmission::Accepted, 1),
                "epoch {epoch}"
            );
            assert_eq!(receiver.last_rx_epoch(), Some(epoch));
        }
        for epoch in [3, 1, u32::MAX] {
            assert_eq!(
                receive_source_byte(&mut receiver, epoch_profile(epoch), 0, 9).0,
                WireAdmission::Stale
            );
        }
    }

    #[test]
    fn expired_windows_are_ignored_and_state_stays_bounded() {
        let mut receiver = WireFecReceiver::new(test_pool());
        let profile = epoch_profile(3);
        // A forward jump must not let the older sequences pile up behind it.
        receive_source_byte(&mut receiver, profile, 4_000_000, 1);
        for sequence in 0..64 {
            assert_eq!(
                receive_source_byte(&mut receiver, profile, sequence, 2),
                (WireAdmission::Stale, 1)
            );
        }
        assert_eq!(receiver.retained_windows(), 1);
        assert_eq!(receiver.delivered_global.len(), 1);
        for sequence in 4_000_001..4_000_100 {
            receive_source_byte(&mut receiver, profile, sequence, 3);
        }
        assert_eq!(receiver.retained_windows(), RECEIVE_WINDOW_LIMIT);
        assert!(receiver.delivered_global.len() <= RECEIVE_WINDOW_LIMIT * 4);
    }

    #[test]
    fn in_quic_symbols_recover_without_delivering_known_sources() {
        let pool = test_pool();
        let profile = epoch_profile(2);
        let sources: Vec<Vec<u8>> =
            (0..4u8).map(|byte| vec![byte + 1; 40 + byte as usize]).collect();
        let mut encoder = crate::Encoder8::new(4, 6);
        let symbol = |source: &[u8]| {
            let mut block = PooledBlock::new(Arc::clone(&pool));
            let len = write_source_symbol(&protected_datagram(source), &mut block).expect("symbol");
            (block, len)
        };
        for (id, source) in sources.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, &protected_datagram(source), &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("repair");
        let mut frame = crate::wire::encode_repair_header(WirePacketMeta {
            sequence: repair.id,
            repair_index: 0,
            systematic: false,
            ..wire_source_meta(profile, 0, 0)
        })
        .expect("repair header")
        .to_vec();
        frame.extend_from_slice(repair.payload_slice().expect("repair payload"));

        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut recovered = Vec::new();
        for sequence in [0u64, 3] {
            let (block, len) = symbol(&sources[sequence as usize]);
            receiver
                .receive_source_symbol(
                    wire_source_meta(profile, sequence, 0),
                    block,
                    len,
                    &mut recovered,
                )
                .expect("known source");
            assert!(recovered.is_empty(), "QUIC already delivered this packet");
        }
        // Two sources are missing, so the repair alone cannot help yet.
        receiver.receive_repair_symbol(&frame, &mut recovered).expect("repair");
        assert!(recovered.is_empty());
        let (block, len) = symbol(&sources[1]);
        let report = receiver
            .receive_source_symbol(wire_source_meta(profile, 1, 0), block, len, &mut recovered)
            .expect("late source");
        assert_eq!(report.recovered_packets, 1);
        match recovered.as_slice() {
            [WireDelivery::Owned(packet)] => {
                assert_eq!((packet.id, packet.payload_slice()), (2, Some(&sources[2][..])));
            }
            _ => panic!("exactly the missing source must be recovered"),
        }
        assert_eq!(
            receiver.receive_repair_symbol(&frame, &mut recovered).map(|report| report.admission),
            Ok(WireAdmission::Duplicate)
        );
    }

    // ---- TODO-1018: sliding-window (convolutional) FEC ----

    fn sliding_profile(depth: u8) -> WireProfile {
        WireProfile {
            epoch: 21,
            codec: WireCodec::StreamingGf8,
            source_count: 4 * depth as u16,
            total_count: 8 * depth as u16,
            interleave_depth: depth,
        }
    }

    fn sliding_encoder(k: usize, n: usize, depth: usize) -> crate::InterleavedEncoder {
        crate::InterleavedEncoder::new_with_policy(
            FecMode::Streaming,
            k,
            n,
            depth,
            &FecRuntimePolicy::detect(),
        )
    }

    fn wire_source_meta(profile: WireProfile, sequence: u64, window: u32) -> WirePacketMeta {
        WirePacketMeta {
            profile,
            window,
            sequence,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: (sequence % profile.interleave_depth as u64) as u8,
            systematic: true,
            sliding: false,
        }
    }

    /// `receive` clears its output vector per call, so these helpers
    /// accumulate every delivery across calls.
    fn deliver_source(
        receiver: &mut WireFecReceiver,
        meta: WirePacketMeta,
        protected: &[u8],
        wire: &mut [u8],
        decoded: &mut Vec<FecPacket>,
    ) {
        let written = write_packet(meta, protected, wire).expect("source wire");
        let mut out = Vec::new();
        receiver.receive(&wire[..written], &mut out).expect("source receive");
        decoded.append(&mut out);
    }

    fn deliver_sliding_repair(
        receiver: &mut WireFecReceiver,
        profile: WireProfile,
        repair: &FecPacket,
        wire: &mut [u8],
        decoded: &mut Vec<FecPacket>,
    ) {
        let meta = WirePacketMeta {
            profile,
            window: (repair.id / profile.source_count as u64) as u32,
            sequence: repair.id,
            repair_index: (repair.seq >> 4) as u16,
            block_index: (repair.seq & 0x0F) as u8,
            systematic: false,
            sliding: true,
        };
        let written = write_packet(meta, repair.payload_slice().expect("repair payload"), wire)
            .expect("repair wire");
        let mut out = Vec::new();
        receiver.receive(&wire[..written], &mut out).expect("repair receive");
        decoded.append(&mut out);
    }

    #[test]
    fn sliding_repair_recovers_source_across_aligned_window_boundary() {
        // k=4 sliding window: after five sources the trailing window is
        // {1,2,3,4} and a repair anchored at 4 straddles the aligned
        // boundary (window 0 = seqs 0..3, window 1 = seqs 4..7).
        let pool = test_pool();
        let profile = sliding_profile(1);
        let sources: Vec<Vec<u8>> = (0..5u8).map(|i| vec![0xA0 + i; 32 + i as usize]).collect();
        let protected: Vec<Vec<u8>> = sources.iter().map(|s| protected_datagram(s)).collect();
        let mut encoder = sliding_encoder(4, 8, 1);
        for (id, p) in protected.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, p, &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("sliding repair");
        assert_eq!(repair.id, 4, "sliding repair anchors at newest retained source");

        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();
        // Deliver everything the equation covers except seq 3, which
        // lives in the previous aligned window.
        for seq in [1u64, 2, 4] {
            let meta = wire_source_meta(profile, seq, (seq / 4) as u32);
            deliver_source(&mut receiver, meta, &protected[seq as usize], &mut wire, &mut decoded);
        }
        deliver_sliding_repair(&mut receiver, profile, &repair, &mut wire, &mut decoded);

        let recovered: Vec<u64> = decoded.iter().map(|p| p.id).collect();
        assert_eq!(
            recovered.iter().filter(|&&id| id == 3).count(),
            1,
            "sliding equation must recover the pre-window source exactly once, got {recovered:?}"
        );
        let packet = decoded.iter().find(|p| p.id == 3).expect("recovered seq 3");
        assert_eq!(packet.payload_slice(), Some(&sources[3][..]));

        // A late systematic arrival of the same source must not emit a
        // duplicate (receiver-global dedup).
        let meta = wire_source_meta(profile, 3, 0);
        deliver_source(&mut receiver, meta, &protected[3], &mut wire, &mut decoded);
        assert_eq!(decoded.iter().filter(|p| p.id == 3).count(), 1);
    }

    #[test]
    fn sliding_repair_covers_only_the_trailing_window() {
        // After eight sources the lane window holds {4,5,6,7}; the
        // repair must not reach back into the evicted prefix {0..3}.
        let pool = test_pool();
        let profile = sliding_profile(1);
        let sources: Vec<Vec<u8>> = (0..8u8).map(|i| vec![0x30 + i; 24]).collect();
        let protected: Vec<Vec<u8>> = sources.iter().map(|s| protected_datagram(s)).collect();
        let mut encoder = sliding_encoder(4, 8, 1);
        for (id, p) in protected.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, p, &pool));
        }
        let repair = encoder.generate_repair_packet(0, &pool).expect("sliding repair");
        assert_eq!(repair.id, 7);

        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();
        // seq 3 is never delivered and cannot be recovered: it is
        // outside the trailing window the equation covers.
        for seq in [4u64, 5, 7] {
            let meta = wire_source_meta(profile, seq, (seq / 4) as u32);
            deliver_source(&mut receiver, meta, &protected[seq as usize], &mut wire, &mut decoded);
        }
        deliver_sliding_repair(&mut receiver, profile, &repair, &mut wire, &mut decoded);

        assert!(decoded.iter().all(|p| p.id != 3), "evicted sources must not be recoverable");
        let packet = decoded.iter().find(|p| p.id == 6).expect("recovered seq 6");
        assert_eq!(packet.payload_slice(), Some(&sources[6][..]));
    }

    #[test]
    fn sliding_repair_recovers_lane_source_across_windows_interleaved() {
        // depth=2: lane 0 sources are seqs 0,2,4,6,8; after nine feeds
        // the lane window is {2,4,6,8} and the equation anchored at 8
        // straddles the aligned boundary at seq 8.
        let pool = test_pool();
        let profile = sliding_profile(2);
        let sources: Vec<Vec<u8>> = (0..9u8).map(|i| vec![0x50 + i; 24]).collect();
        let protected: Vec<Vec<u8>> = sources.iter().map(|s| protected_datagram(s)).collect();
        let mut encoder = sliding_encoder(8, 16, 2);
        for (id, p) in protected.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, p, &pool));
        }
        // i=0 selects lane 0; its retained window is {2,4,6,8}.
        let repair = encoder.generate_repair_packet(0, &pool).expect("lane repair");
        assert_eq!(repair.id, 8);

        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();
        // Drop seq 6 (window 0, lane 0); deliver the rest of the
        // equation's coverage.
        for seq in [2u64, 4, 8] {
            let meta = wire_source_meta(profile, seq, (seq / 8) as u32);
            deliver_source(&mut receiver, meta, &protected[seq as usize], &mut wire, &mut decoded);
        }
        deliver_sliding_repair(&mut receiver, profile, &repair, &mut wire, &mut decoded);

        let packet = decoded.iter().find(|p| p.id == 6).expect("recovered seq 6");
        assert_eq!(packet.payload_slice(), Some(&sources[6][..]));
        assert_eq!(decoded.iter().filter(|p| p.id == 6).count(), 1);
    }

    #[test]
    fn sliding_burst_recovery_randomized_emit_schedule() {
        // Deterministic pseudo-random schedule: emit a repair after
        // every second source (repair ordinals wrap within capacity),
        // drop a burst straddling the aligned boundary, then verify
        // every source is delivered exactly once with intact payload.
        let pool = test_pool();
        let profile = sliding_profile(1);
        let count = 12usize;
        let sources: Vec<Vec<u8>> = (0..count).map(|i| vec![0x70 + i as u8; 24]).collect();
        let protected: Vec<Vec<u8>> = sources.iter().map(|s| protected_datagram(s)).collect();
        let mut encoder = sliding_encoder(4, 8, 1);
        let capacity = 4usize; // represented repairs: n - k
        let mut repairs = Vec::new();
        let mut state = 0x9E3779B9u32;
        for (id, p) in protected.iter().enumerate() {
            encoder.take_packet(source_packet(id as u64, p, &pool));
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            if !state.is_multiple_of(3) && id >= 3 {
                let repair =
                    encoder.generate_repair_packet(id % capacity, &pool).expect("scheduled repair");
                repairs.push(repair);
            }
        }

        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut wire = vec![0u8; 256];
        let mut decoded = Vec::new();
        // Drop the boundary-straddling burst {3,4,5} plus seq 9; feed
        // survivors and repairs in emission order.
        let dropped = [3u64, 4, 5, 9];
        let mut repair_iter = repairs.iter();
        state = 0x9E3779B9u32;
        for id in 0..count as u64 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let emitted = !state.is_multiple_of(3) && id >= 3;
            if !dropped.contains(&id) {
                let meta = wire_source_meta(profile, id, (id / 4) as u32);
                deliver_source(
                    &mut receiver,
                    meta,
                    &protected[id as usize],
                    &mut wire,
                    &mut decoded,
                );
            }
            if emitted {
                let repair = repair_iter.next().expect("matching repair");
                deliver_sliding_repair(&mut receiver, profile, repair, &mut wire, &mut decoded);
            }
        }

        for id in 0..count as u64 {
            let matches: Vec<_> = decoded.iter().filter(|p| p.id == id).collect();
            assert_eq!(matches.len(), 1, "seq {id} must be delivered exactly once");
            assert_eq!(matches[0].payload_slice(), Some(&sources[id as usize][..]));
        }
    }

    #[test]
    fn sliding_code_recovers_a_pair_at_every_position_and_repair_phase() {
        let pool = test_pool();
        let profile = WireProfile { source_count: 8, total_count: 24, ..sliding_profile(1) };
        // Very different lengths: a recovered source must never be cut to the
        // length of a shorter equation.
        let sources: Vec<Vec<u8>> =
            (0..32usize).map(|i| vec![i as u8 + 1; 20 + (i * 37) % 200]).collect();
        for (phase, first_lost) in
            (0..2).flat_map(|phase| (0..24u64).map(move |lost| (phase, lost)))
        {
            let mut encoder = sliding_encoder(8, 16, 1);
            let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
            let mut wire = vec![0u8; 512];
            let mut decoded = Vec::new();
            for (id, source) in sources.iter().enumerate() {
                let protected = protected_datagram(source);
                encoder.take_packet(source_packet(id as u64, &protected, &pool));
                if !(first_lost..first_lost + 2).contains(&(id as u64)) {
                    let meta = wire_source_meta(profile, id as u64, (id / 8) as u32);
                    deliver_source(&mut receiver, meta, &protected, &mut wire, &mut decoded);
                }
                if id % 2 == phase {
                    let repair = encoder.generate_repair_packet(id / 2, &pool).expect("repair");
                    deliver_sliding_repair(
                        &mut receiver,
                        profile,
                        &repair,
                        &mut wire,
                        &mut decoded,
                    );
                }
            }
            decoded.sort_by_key(|packet| packet.id);
            let received: Vec<_> = decoded.iter().map(|p| (p.id, p.payload_slice())).collect();
            let expected: Vec<_> =
                sources.iter().enumerate().map(|(id, s)| (id as u64, Some(&s[..]))).collect();
            assert_eq!(received.len(), 32, "phase {phase}, loss at {first_lost}");
            assert_eq!(received, expected, "phase {phase}, loss at {first_lost}");
        }
    }

    #[test]
    fn sliding_wire_metadata_round_trips_and_validates() {
        let profile = sliding_profile(1);
        let meta = WirePacketMeta {
            profile,
            window: 1,
            sequence: 5,
            repair_index: 2,
            block_index: 0,
            systematic: false,
            sliding: true,
        };
        let mut wire = vec![0u8; 256];
        let payload = vec![0x42; 40];
        let written = write_packet(meta, &payload, &mut wire).expect("sliding wire write");
        let parsed = parse_packet(&wire[..written]).expect("sliding wire parse");
        assert!(parsed.meta.sliding);
        assert_eq!(parsed.meta.sequence, 5);
        assert_eq!(parsed.meta.window, 1);
        assert_eq!(parsed.meta.repair_index, 2);

        // Sliding is repair-only: systematic + sliding must be rejected.
        let bad = WirePacketMeta { systematic: true, sliding: true, ..meta };
        assert!(bad.validate().is_err());
        // Sliding is StreamingGf8-only: other codecs reject it.
        let bad_codec = WirePacketMeta {
            profile: WireProfile { codec: WireCodec::Gf8, ..profile },
            sliding: true,
            ..meta
        };
        assert!(bad_codec.validate().is_err());
        // The anchor's aligned window must match (no cross-window smear).
        let bad_window = WirePacketMeta { window: 0, ..meta };
        assert!(bad_window.validate().is_err());
        // A legacy aligned repair stays valid and parses sliding=false.
        let legacy = WirePacketMeta { sliding: false, ..meta };
        legacy.validate().expect("legacy aligned repair stays valid");
        let written = write_packet(legacy, &payload, &mut wire).expect("legacy write");
        let parsed = parse_packet(&wire[..written]).expect("legacy parse");
        assert!(!parsed.meta.sliding);
    }
}
