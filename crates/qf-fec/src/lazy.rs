//! Lazy decoder orchestration for the FEC receive path.

use crate::codecs::{FecMode, FecPacket};
use crate::decoders::{validate_decoder_dimensions, MAX_DECODER_SOURCE_COUNT};
use crate::policy::FecRuntimePolicy;
use crate::target::{fec_backend_family, FecBackendFamily};
use crate::variants::DecoderVariant;
use crate::wire::WireCodec;
use qf_memory_pool::MemoryPool;
use qf_telemetry as telemetry;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

/// LazyDecoder defers heavy decoding until loss evidence makes recovery useful.
#[doc(hidden)]
pub struct LazyDecoder {
    inner: DecoderVariant,
    pending_sources: VecDeque<FecPacket>,
    pending_repairs: VecDeque<FecPacket>,
    seen_seqs: HashSet<u64>,
    seen_seq_min: Option<u64>,
    seen_seq_max: Option<u64>,
    k: usize,
    depth: usize,
    expected_seq: u64,
    max_pending: usize,
    lazy_enabled: bool,
    streaming_mode: bool,
    wire_streaming_loss_signaled: bool,
    repairs_skipped: u64,
    full_recovery_pending: bool,
    partial_recovery_pending: bool,
    /// Newest block position that an equation in the inner decoder covers. A
    /// source at or below it can complete that equation when it arrives late.
    equation_frontier: Option<u64>,
}

impl LazyDecoder {
    /// Construct a decoder from a validated wire codec and bounded wire profile values.
    #[doc(hidden)]
    pub fn new_for_wire(
        codec: WireCodec,
        k: usize,
        pool: Arc<MemoryPool>,
        policy: &FecRuntimePolicy,
        depth: usize,
        seed: u64,
        fountain_repair_limit: usize,
    ) -> Self {
        let dimensions_valid =
            validate_decoder_dimensions(k, depth, MAX_DECODER_SOURCE_COUNT).is_ok();
        let effective_k = if dimensions_valid { k } else { 0 };
        let effective_depth = if dimensions_valid { depth } else { 1 };
        Self {
            inner: DecoderVariant::new_for_wire(
                codec,
                effective_k,
                pool,
                policy,
                effective_depth,
                seed,
                fountain_repair_limit,
            ),
            pending_sources: VecDeque::with_capacity(effective_k),
            pending_repairs: VecDeque::with_capacity(32),
            seen_seqs: HashSet::new(),
            seen_seq_min: None,
            seen_seq_max: None,
            k: effective_k,
            depth: effective_depth,
            expected_seq: 0,
            max_pending: 64,
            lazy_enabled: policy.lazy_enabled,
            streaming_mode: codec == WireCodec::StreamingGf8,
            wire_streaming_loss_signaled: codec == WireCodec::StreamingGf8,
            repairs_skipped: 0,
            full_recovery_pending: false,
            partial_recovery_pending: false,
            equation_frontier: None,
        }
    }

    /// Create a test decoder with auto-detected policy.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn new(mode: FecMode, k: usize, pool: Arc<MemoryPool>) -> Self {
        let policy = FecRuntimePolicy::detect();
        Self::new_with_policy(mode, k, pool, &policy)
    }

    /// Create a test decoder with explicit policy.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn new_with_policy(
        mode: FecMode,
        k: usize,
        pool: Arc<MemoryPool>,
        policy: &FecRuntimePolicy,
    ) -> Self {
        Self::new_with_depth(mode, k, pool, policy, 1)
    }

    /// Create a decoder with explicit interleave depth and runtime policy.
    #[doc(hidden)]
    pub fn new_with_depth(
        mode: FecMode,
        k: usize,
        pool: Arc<MemoryPool>,
        policy: &FecRuntimePolicy,
        depth: usize,
    ) -> Self {
        let dimensions_valid =
            validate_decoder_dimensions(k, depth, MAX_DECODER_SOURCE_COUNT).is_ok();
        let effective_k = if dimensions_valid { k } else { 0 };
        let effective_depth = if dimensions_valid { depth } else { 1 };
        Self {
            inner: DecoderVariant::new_with_depth(mode, effective_k, pool, policy, effective_depth),
            pending_sources: VecDeque::with_capacity(effective_k),
            pending_repairs: VecDeque::with_capacity(32),
            seen_seqs: HashSet::new(),
            seen_seq_min: None,
            seen_seq_max: None,
            k: effective_k,
            depth: effective_depth,
            expected_seq: 0,
            max_pending: 64,
            lazy_enabled: policy.lazy_enabled,
            streaming_mode: fec_backend_family(mode) == FecBackendFamily::Streaming,
            wire_streaming_loss_signaled: false,
            repairs_skipped: 0,
            full_recovery_pending: false,
            partial_recovery_pending: false,
            equation_frontier: None,
        }
    }

    #[inline]
    fn source_block_seq(&self, seq: u64) -> u64 {
        seq / self.depth as u64
    }

    #[inline]
    fn has_gaps(&self) -> bool {
        let (Some(first), Some(last)) = (self.seen_seq_min, self.seen_seq_max) else {
            return false;
        };
        last.saturating_sub(first).saturating_add(1) > self.seen_seqs.len() as u64
    }

    /// Newest block position a repair covers. A fountain repair has a symbol id
    /// instead of an anchor and covers its whole window.
    fn last_covered(&self, repair: &FecPacket) -> u64 {
        match self.inner {
            DecoderVariant::Fountain(_) => u64::MAX,
            _ => repair.id / self.depth as u64,
        }
    }

    fn flush_to_decoder(&mut self) -> bool {
        let mut flushed_repair = false;
        while let Some(source) = self.pending_sources.pop_front() {
            self.inner.take_packet(source);
        }
        while let Some(repair) = self.pending_repairs.pop_front() {
            self.equation_frontier = self.equation_frontier.max(Some(self.last_covered(&repair)));
            self.inner.take_packet(repair);
            flushed_repair = true;
        }
        flushed_repair
    }

    #[inline]
    fn push_pending_source(&mut self, source: FecPacket) {
        if self.k == 0 {
            return;
        }
        if self.pending_sources.len() >= self.k {
            self.pending_sources.pop_front();
        }
        self.pending_sources.push_back(source);
    }

    /// Feed one source or repair packet into the lazy receive state machine.
    pub fn take_packet(&mut self, packet: FecPacket) {
        if self.k == 0 {
            return;
        }

        if packet.is_systematic {
            let block_seq = self.source_block_seq(packet.seq);
            self.seen_seqs.insert(block_seq);
            self.seen_seq_min = Some(self.seen_seq_min.map_or(block_seq, |min| min.min(block_seq)));
            self.seen_seq_max = Some(self.seen_seq_max.map_or(block_seq, |max| max.max(block_seq)));
            self.expected_seq = self.expected_seq.max(block_seq.saturating_add(1));

            if !self.lazy_enabled {
                self.inner.take_packet(packet);
                self.full_recovery_pending = true;
                return;
            }

            let cur_block = self.source_block_seq(packet.seq);
            // A repair that overtook its sources counts as covering them.
            let covered = self.equation_frontier.is_some_and(|frontier| cur_block <= frontier)
                || self.pending_repairs.iter().any(|repair| {
                    let last = self.last_covered(repair);
                    cur_block <= last && (last == u64::MAX || last - cur_block < self.k as u64)
                });
            if self.has_gaps() {
                // TODO-897: A permanent loss keeps has_gaps() true forever, so
                // the clean-path clear below is unreachable and seen_seqs leaks
                // (~0.5-1 MB/s at 10k pps). Reset the tracking window BEFORE the
                // flush/push decision, while no recovery is in flight (buffers
                // empty after the previous repair-driven flush) and the newest
                // block is a full window past the tracked minimum. At that point
                // every tracked block is older than any repair can still
                // reconstruct, and the fresh window starts clean. The in-flight
                // guard keeps the exact-delivery and no-duplication e2e
                // contracts intact because buffered sources/repairs are never
                // discarded.
                if self.pending_sources.is_empty()
                    && self.pending_repairs.is_empty()
                    && self
                        .seen_seq_min
                        .is_some_and(|min| cur_block.saturating_sub(min) >= self.k as u64 * 2)
                {
                    self.seen_seqs.clear();
                    self.seen_seqs.insert(cur_block);
                    self.seen_seq_min = Some(cur_block);
                    self.seen_seq_max = Some(cur_block);
                }
            }
            if covered || (self.has_gaps() && !self.pending_repairs.is_empty()) {
                self.flush_to_decoder();
                self.inner.take_packet(packet);
                self.full_recovery_pending = true;
            } else if self.has_gaps() {
                self.push_pending_source(packet);
            } else {
                self.repairs_skipped += self.pending_repairs.len() as u64;
                self.pending_repairs.clear();
                if self.seen_seqs.len() >= self.k && self.seen_seqs.len().is_multiple_of(self.k) {
                    self.seen_seqs.clear();
                    self.seen_seq_min = None;
                    self.seen_seq_max = None;
                    if self.wire_streaming_loss_signaled {
                        // Equations of the next window slide back over this one.
                        self.push_pending_source(packet);
                    } else {
                        self.pending_sources.clear();
                    }
                } else {
                    self.push_pending_source(packet);
                }
            }
        } else {
            if self.wire_streaming_loss_signaled {
                self.pending_repairs.push_back(packet);
                if self.flush_to_decoder() {
                    self.full_recovery_pending = true;
                }
                return;
            }
            if !self.lazy_enabled {
                self.inner.take_packet(packet);
                self.full_recovery_pending = true;
                return;
            }

            let repair_anchor_block = packet.id / self.depth as u64;
            self.pending_repairs.push_back(packet);
            let incomplete_tail = !self.seen_seqs.len().is_multiple_of(self.k);
            let tail_loss_repair = if self.streaming_mode && incomplete_tail {
                // TODO-1018: a sliding repair straddling the coverage
                // frontier (cover_start <= seen_max < anchor) provably
                // covers unseen sources at the delivery edge - flush it
                // instead of batching to the stale missing-tail threshold,
                // which stranded burst tails. Repairs anchored far past
                // the frontier stay in the bounded pending ring: flushing
                // them early would grow the inner equation set unbounded.
                // Recovered sources advance seen_max in get_result, so
                // deep bursts admit the next straddling repair each round.
                self.seen_seq_max.is_some_and(|max| {
                    repair_anchor_block > max
                        && repair_anchor_block.saturating_sub(self.k as u64 - 1) <= max
                }) || self.pending_repairs.len() >= self.k
            } else {
                incomplete_tail
            };
            if self.has_gaps() || self.pending_repairs.len() >= self.max_pending {
                if self.flush_to_decoder() {
                    self.full_recovery_pending = true;
                }
            } else if tail_loss_repair {
                self.full_recovery_pending = true;
            }
        }
    }

    /// Run full recovery after flushing lazy state into the active decoder.
    pub fn get_result(&mut self) -> Option<VecDeque<FecPacket>> {
        let _ = self.flush_to_decoder();
        telemetry::FEC_LAZY_SKIPPED
            .fetch_add(self.repairs_skipped, std::sync::atomic::Ordering::Relaxed);
        self.repairs_skipped = 0;
        let result = self.inner.get_result();
        self.full_recovery_pending = false;
        if let Some(ref packets) = result {
            // TODO-1018: a recovered source is delivery evidence - fold it
            // into seen tracking so the coverage frontier advances and the
            // next straddling sliding repair is admitted rather than
            // stranded behind a stale seen_seq_max.
            for packet in packets {
                let block_seq = self.source_block_seq(packet.seq);
                self.seen_seqs.insert(block_seq);
                self.seen_seq_min =
                    Some(self.seen_seq_min.map_or(block_seq, |min| min.min(block_seq)));
                self.seen_seq_max =
                    Some(self.seen_seq_max.map_or(block_seq, |max| max.max(block_seq)));
            }
            self.partial_recovery_pending = false;
        }
        result
    }

    /// Whether recovery work is currently useful.
    #[inline]
    pub fn recovery_needed(&self) -> bool {
        !self.lazy_enabled || self.full_recovery_pending || self.partial_recovery_pending
    }

    /// Whether callers should run full recovery rather than only drain peeled results.
    #[inline]
    pub fn full_recovery_needed(&self) -> bool {
        !self.lazy_enabled || self.full_recovery_pending
    }

    /// Drain available partial decoded packets.
    pub fn get_partial_result(&mut self) -> VecDeque<FecPacket> {
        let result = self.inner.get_partial_result();
        self.partial_recovery_pending = false;
        result
    }

    /// Inject an already-known systematic packet directly into the inner
    /// decoder, bypassing lazy buffering (TODO-1018). Sliding-window
    /// equations may cover sources delivered in a previous aligned
    /// window; seeding them as known keeps those equations solvable
    /// instead of underdetermined.
    #[doc(hidden)]
    pub fn seed_known_source(&mut self, packet: FecPacket) {
        if packet.is_systematic {
            self.inner.take_packet(packet);
        }
    }

    /// Borrow a known source symbol by id (TODO-1018). Sources can sit
    /// in the lazy `pending_sources` buffer before flush, so both stores
    /// are consulted.
    #[doc(hidden)]
    pub fn known_source(&self, id: u64) -> Option<&[u8]> {
        if let Some(bytes) = self.inner.known_source(id) {
            return Some(bytes);
        }
        self.pending_sources
            .iter()
            .find(|p| p.id == id && p.is_systematic)
            .and_then(|p| p.payload_slice())
    }

    /// Whether any unsolved equation or buffered repair covers `sid`
    /// (TODO-1018). A late systematic arrival is forwarded to the
    /// sibling window's decoder only when something there can use it.
    #[doc(hidden)]
    pub fn pending_covers(&self, sid: u64) -> bool {
        if self.inner.pending_covers(sid) {
            return true;
        }
        self.pending_repairs.iter().any(|p| {
            p.coefficients.as_ref().is_some_and(|coeffs| {
                let len = p.coeff_len.min(coeffs.len());
                crate::decoders::coeff_covers(self.k, self.depth, p.id, &coeffs[..len], sid)
            })
        })
    }

    /// Update the connection-local fountain seed when the active decoder is fountain-based.
    #[doc(hidden)]
    pub fn set_fountain_seed(&mut self, seed: u64) {
        self.inner.set_fountain_seed(seed);
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn pending_repairs_capacity(&self) -> usize {
        self.pending_repairs.capacity()
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn pending_repairs_len(&self) -> usize {
        self.pending_repairs.len()
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn pending_sources_len(&self) -> usize {
        self.pending_sources.len()
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn seen_seqs_len(&self) -> usize {
        self.seen_seqs.len()
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn pending_repairs_max(&self) -> usize {
        self.max_pending
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn full_recovery_pending(&self) -> bool {
        self.full_recovery_pending
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn partial_recovery_pending(&self) -> bool {
        self.partial_recovery_pending
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn decoder_policy(&self) -> Option<&str> {
        match &self.inner {
            DecoderVariant::GF8(decoder) => Some(decoder.decoder_policy.as_str()),
            _ => None,
        }
    }

    #[cfg(any(test, feature = "rust-tests"))]
    pub fn fountain_symbol_size(&self) -> Option<usize> {
        match &self.inner {
            DecoderVariant::Fountain(decoder) => Some(decoder.symbol_size()),
            _ => None,
        }
    }
}
