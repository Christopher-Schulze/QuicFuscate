//! Recovers sources from sliding-window repairs by Gauss-Jordan elimination.

use crate::codecs::FecPacket;
use crate::gf_tables;
use crate::wire::MAX_SOURCE_COUNT;
use qf_memory_pool::{MemoryPool, PooledBlock};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

/// One repair that still misses at least two sources.
struct Equation {
    /// Newest source that the equation covers.
    anchor: u64,
    /// One coefficient per window position. A known source has none left.
    coefficients: Vec<u8>,
    data: PooledBlock,
    len: usize,
}

/// Source at window position `position` of an equation that ends at `anchor`.
fn source_at(window: usize, anchor: u64, position: usize) -> Option<u64> {
    anchor.checked_sub((window - 1 - position) as u64)
}

impl Equation {
    /// Every source that the equation still misses, with its position.
    fn open_sources(&self) -> impl Iterator<Item = (usize, u64)> + '_ {
        let window = self.coefficients.len();
        self.coefficients
            .iter()
            .enumerate()
            .filter(|(_, &coefficient)| coefficient != 0)
            .filter_map(move |(position, _)| {
                source_at(window, self.anchor, position).map(|source| (position, source))
            })
    }
}

/// Decoder for one sender epoch.
#[doc(hidden)]
pub struct Decoder {
    window: usize,
    mem_pool: Arc<MemoryPool>,
    known: HashMap<u64, FecPacket>,
    equations: VecDeque<Equation>,
    recovered: VecDeque<FecPacket>,
}

impl Decoder {
    /// Create a decoder for repairs over `window` sources, at most
    /// [`MAX_SOURCE_COUNT`]. A window outside that range accepts nothing.
    pub fn new(window: usize, mem_pool: Arc<MemoryPool>) -> Self {
        gf_tables::init_tables();
        Self {
            window: if window <= usize::from(MAX_SOURCE_COUNT) { window } else { 0 },
            mem_pool,
            known: HashMap::new(),
            equations: VecDeque::new(),
            recovered: VecDeque::new(),
        }
    }

    /// Unsolved equations that are kept: a full window of repairs and as many of
    /// the window before it.
    fn equation_limit(&self) -> usize {
        2 * self.window
    }

    /// Learn a source or a repair. The input may be hostile, so nothing about it
    /// is assumed.
    pub fn take_packet(&mut self, packet: FecPacket) {
        if self.window == 0 {
            return;
        }
        if packet.is_systematic {
            let fits = packet
                .payload_slice()
                .is_some_and(|payload| payload.len() <= self.mem_pool.block_size());
            if !fits || self.known.contains_key(&packet.id) {
                return;
            }
            let source = packet.id;
            self.known.insert(source, packet);
            let is_missing = self
                .equations
                .iter()
                .any(|equation| equation.open_sources().any(|(_, open)| open == source));
            if is_missing {
                self.solve();
            }
        } else if let Some(mut equation) = self.equation(&packet) {
            if self.reduce(&mut equation) {
                self.solve();
                return;
            }
            if self.equations.len() >= self.equation_limit() {
                self.equations.pop_front();
                qf_telemetry::FEC_DECODER_EQUATION_EVICTIONS.inc();
            }
            self.equations.push_back(equation);
            self.eliminate();
        }
    }

    /// Take the sources that were recovered since the last call.
    pub fn take_recovered(&mut self) -> VecDeque<FecPacket> {
        std::mem::take(&mut self.recovered)
    }

    /// Forget sources before `horizon` and every equation that still needs one.
    pub fn forget_before(&mut self, horizon: u64) {
        self.known.retain(|&source, _| source >= horizon);
        self.equations.retain(|equation| {
            equation.open_sources().next().is_some_and(|(_, oldest)| oldest >= horizon)
        });
    }

    fn equation(&self, repair: &FecPacket) -> Option<Equation> {
        qf_telemetry::FEC_DECODER_EQUATIONS.inc();
        let payload = repair.payload_slice()?;
        let coefficients = repair.coefficients.as_ref()?.get(..repair.coeff_len)?;
        // Positions before the first source of a stream carry no coefficient.
        let oldest = coefficients.iter().position(|&coefficient| coefficient != 0)?;
        if coefficients.len() != self.window || payload.len() > self.mem_pool.block_size() {
            return None;
        }
        source_at(self.window, repair.id, oldest)?;
        let mut data = PooledBlock::with_len(Arc::clone(&self.mem_pool), payload.len());
        data[..payload.len()].copy_from_slice(payload);
        Some(Equation {
            anchor: repair.id,
            coefficients: coefficients.to_vec(),
            data,
            len: payload.len(),
        })
    }

    /// Take all known sources out of the equation. Returns whether it is spent:
    /// it either recovered its last open source or has nothing left to tell.
    fn reduce(&mut self, equation: &mut Equation) -> bool {
        let mut open = None;
        let mut several_open = false;
        for position in 0..self.window {
            let coefficient = equation.coefficients[position];
            let Some(source) = source_at(self.window, equation.anchor, position) else {
                continue;
            };
            if coefficient == 0 {
                continue;
            }
            if let Some(known) = self.known.get(&source).and_then(FecPacket::payload_slice) {
                let len = equation.len.min(known.len());
                gf_tables::gf_mul_scalar_slice(
                    coefficient,
                    &known[..len],
                    &mut equation.data[..len],
                );
                equation.coefficients[position] = 0;
            } else if open.is_some() {
                several_open = true;
            } else {
                open = Some((source, coefficient));
            }
        }
        if several_open {
            return false;
        }
        if let Some((source, coefficient)) = open {
            let mut symbol = PooledBlock::with_len(Arc::clone(&self.mem_pool), equation.len);
            symbol[..equation.len].fill(0);
            gf_tables::gf_mul_scalar_slice(
                gf_tables::gf_inv8(coefficient),
                &equation.data[..equation.len],
                &mut symbol[..equation.len],
            );
            self.recover(source, symbol, equation.len);
        }
        true
    }

    fn recover(&mut self, source: u64, symbol: PooledBlock, len: usize) {
        let pool = Arc::clone(&self.mem_pool);
        let packet = FecPacket::from_pooled_blocks(source, Some(symbol), len, true, None, 0, pool);
        if let Ok(packet) = packet {
            self.known.insert(source, packet.clone());
            self.recovered.push_back(packet);
        }
    }

    /// Solve one open source after the other, then all that is left together.
    fn solve(&mut self) {
        loop {
            let before = self.equations.len();
            let mut equations = std::mem::take(&mut self.equations);
            equations.retain_mut(|equation| !self.reduce(equation));
            self.equations = equations;
            if self.equations.len() == before {
                break;
            }
        }
        self.eliminate();
    }

    fn eliminate(&mut self) {
        let started = std::time::Instant::now();
        let solved = self.try_eliminate();
        qf_telemetry::FEC_DECODER_SOLVE_ATTEMPTS.inc();
        qf_telemetry::FEC_DECODER_SOLVE_TIME_NS
            .inc_by(started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
        if solved {
            qf_telemetry::FEC_DECODER_SOLVE_SUCCESSES.inc();
        }
    }

    fn try_eliminate(&mut self) -> bool {
        // Sliding equations cover different sources and so differ in length. A
        // shorter one is zero-padded: all sources it covers end before it does.
        let symbol_len = self.equations.iter().map(|equation| equation.len).max().unwrap_or(0);
        let unknowns: Vec<u64> = self
            .equations
            .iter()
            .flat_map(|equation| equation.open_sources().map(|(_, source)| source))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unknowns.is_empty() || symbol_len == 0 {
            return false;
        }
        let u = unknowns.len();
        let m = self.equations.len();
        // Equations over one and the same window are solvable only together. In a
        // sliding window some of them can be, even while newer losses stay open.
        let anchor = self.equations.front().map(|equation| equation.anchor);
        if m < u && self.equations.iter().all(|equation| Some(equation.anchor) == anchor) {
            return false;
        }

        // Gauss-Jordan over the coefficients only. The right half of every row
        // records which equations it combines, so symbol data is touched once and
        // only for sources that turn out to be determined.
        let mut rows = vec![vec![0u8; u + m]; m];
        for (index, equation) in self.equations.iter().enumerate() {
            rows[index][u + index] = 1;
            for (position, source) in equation.open_sources() {
                if let Ok(column) = unknowns.binary_search(&source) {
                    rows[index][column] = equation.coefficients[position];
                }
            }
        }
        let mut pivots = Vec::with_capacity(u.min(m));
        for column in 0..u {
            let row = pivots.len();
            let Some(found) = (row..m).find(|&candidate| rows[candidate][column] != 0) else {
                continue;
            };
            rows.swap(row, found);
            let inverse = gf_tables::gf_inv8(rows[row][column]);
            for cell in &mut rows[row] {
                *cell = gf_tables::gf_mul_table(*cell, inverse);
            }
            let pivot_row = rows[row].clone();
            for (index, other) in rows.iter_mut().enumerate() {
                let factor = other[column];
                if index != row && factor != 0 {
                    gf_tables::gf_mul_scalar_slice(factor, &pivot_row, other);
                }
            }
            pivots.push(column);
        }

        // A pivot row without another unknown is the solution for its source.
        // Known sources were already taken out of every equation.
        let mut solutions = Vec::new();
        for (row, &column) in rows.iter().zip(&pivots) {
            if row[..u].iter().enumerate().any(|(other, &cell)| other != column && cell != 0) {
                continue;
            }
            let mut symbol = PooledBlock::with_len(Arc::clone(&self.mem_pool), symbol_len);
            symbol[..symbol_len].fill(0);
            for (equation, &factor) in self.equations.iter().zip(&row[u..]) {
                gf_tables::gf_mul_scalar_slice(
                    factor,
                    &equation.data[..equation.len],
                    &mut symbol[..equation.len],
                );
            }
            solutions.push((unknowns[column], symbol));
        }
        if solutions.is_empty() {
            return false;
        }
        let complete = solutions.len() == u;
        for (source, symbol) in solutions {
            self.recover(source, symbol, symbol_len);
        }
        if complete {
            self.equations.clear();
        } else {
            // Take the new sources out of the equations that stay open.
            let mut open = std::mem::take(&mut self.equations);
            open.retain_mut(|equation| !self.reduce(equation));
            self.equations = open;
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn known_sources(&self) -> usize {
        self.known.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codecs::Encoder;

    fn source(id: u64, pool: &Arc<MemoryPool>) -> FecPacket {
        FecPacket::from_block(id, &[id as u8 + 1; 32], Arc::clone(pool)).expect("source")
    }

    fn repair(id: u64, coefficients: &[u8], pool: &Arc<MemoryPool>) -> FecPacket {
        let mut row = PooledBlock::new(Arc::clone(pool));
        row[..coefficients.len()].copy_from_slice(coefficients);
        FecPacket::from_pooled_blocks(
            id,
            Some(PooledBlock::new(Arc::clone(pool))),
            16,
            false,
            Some(row),
            coefficients.len(),
            Arc::clone(pool),
        )
        .expect("repair")
    }

    fn recovered_ids(decoder: &mut Decoder) -> Vec<u64> {
        let mut ids: Vec<_> = decoder.take_recovered().iter().map(|packet| packet.id).collect();
        ids.sort_unstable();
        ids
    }

    #[test]
    fn as_many_repairs_as_losses_recover_a_whole_window() {
        let pool = Arc::new(MemoryPool::new(64, 256));
        let mut encoder = Encoder::new(4);
        (0..8).for_each(|id| encoder.take_packet(source(id, &pool)));
        let mut decoder = Decoder::new(4, Arc::clone(&pool));
        for ordinal in 0..4 {
            assert!(decoder.take_recovered().is_empty(), "{ordinal} repairs for 4 losses");
            decoder.take_packet(encoder.generate_repair_packet(ordinal, &pool).expect("repair"));
        }
        let mut recovered = decoder.take_recovered();
        recovered.make_contiguous().sort_by_key(|packet| packet.id);
        for (packet, id) in recovered.iter().zip(4..8) {
            assert_eq!(
                (packet.id, packet.payload_slice()),
                (id, source(id, &pool).payload_slice())
            );
        }
        assert_eq!(recovered.len(), 4);
        assert!(decoder.equations.is_empty());
    }

    #[test]
    fn older_losses_come_back_while_newer_ones_stay_open() {
        let pool = Arc::new(MemoryPool::new(64, 256));
        let mut encoder = Encoder::new(4);
        let mut decoder = Decoder::new(4, Arc::clone(&pool));
        // Lost: 2 and 3, then 5, 6 and 7. Repairs end at 4 (twice) and at 7.
        for id in 0..8 {
            encoder.take_packet(source(id, &pool));
            if [0, 1, 4].contains(&id) {
                decoder.take_packet(source(id, &pool));
            }
            for ordinal in 0..[0, 0, 0, 0, 2, 0, 0, 1][id as usize] {
                let repair = encoder.generate_repair_packet(ordinal, &pool).expect("repair");
                decoder.take_packet(repair);
            }
        }
        assert_eq!(recovered_ids(&mut decoder), [2, 3]);
        assert_eq!(decoder.equations.len(), 1);
        decoder.take_packet(source(5, &pool));
        decoder.take_packet(source(6, &pool));
        assert_eq!(recovered_ids(&mut decoder), [7]);
    }

    #[test]
    fn a_flood_of_unsolvable_repairs_keeps_a_bounded_number() {
        let pool = Arc::new(MemoryPool::new(64, 256));
        let mut decoder = Decoder::new(4, Arc::clone(&pool));
        for id in 3..100 {
            decoder.take_packet(repair(id * 4, &[1, 1, 1, 1], &pool));
            assert!(decoder.equations.len() <= decoder.equation_limit());
        }
        assert_eq!(decoder.equations.len(), decoder.equation_limit());
        assert!(decoder.take_recovered().is_empty(), "equal equations solve nothing");
    }

    #[test]
    fn forgetting_drops_old_sources_and_equations_that_need_them() {
        let pool = Arc::new(MemoryPool::new(64, 256));
        let mut decoder = Decoder::new(4, Arc::clone(&pool));
        decoder.take_packet(source(1, &pool));
        decoder.take_packet(source(9, &pool));
        decoder.take_packet(repair(5, &[1, 1, 1, 1], &pool));
        decoder.take_packet(repair(11, &[1, 1, 1, 1], &pool));
        decoder.forget_before(8);
        assert_eq!(decoder.known.keys().copied().collect::<Vec<_>>(), [9]);
        assert_eq!(decoder.equations.iter().map(|open| open.anchor).collect::<Vec<_>>(), [11]);
    }

    #[test]
    fn repairs_that_fit_no_window_are_ignored() {
        let pool = Arc::new(MemoryPool::new(64, 256));
        for (window, id, coefficients) in [
            (4, 7, &[1u8, 1, 1][..]),     // too short
            (4, 7, &[1, 1, 1, 1, 1][..]), // too long
            (4, 7, &[0, 0, 0, 0][..]),    // covers nothing
            (4, 1, &[1, 1, 1, 1][..]),    // reaches before the first source
            (0, 7, &[1][..]),
            (256, 7, &[1; 4][..]),
        ] {
            let mut decoder = Decoder::new(window, Arc::clone(&pool));
            decoder.take_packet(repair(id, coefficients, &pool));
            assert!(decoder.equations.is_empty(), "window {window}, {coefficients:?}");
        }
    }
}
