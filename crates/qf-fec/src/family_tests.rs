//! The streaming code against every block code of the same overhead.
//!
//! A block of `k` sources with `r` repairs can never recover more than `r` losses, whatever field
//! or matrix it uses. The model below reaches that bound, so it is at least as good as each
//! former family of that size: Reed-Solomon, fountain and the low-cost blocks.

use crate::wire::{self, WirePacketMeta, WireProfile};
use crate::{AdaptiveFec, Coded, FecConfig, FecMode, FecPacket, WireFecReceiver};
use qf_memory_pool::{MemoryPool, PooledBlock};
use std::sync::Arc;

const PAYLOAD: usize = 16;

/// Losses in wire order, either independent or in bursts of `burst` packets on average.
struct Losses {
    state: u64,
    loss: f64,
    burst: f64,
    in_burst: bool,
}

impl Losses {
    fn new(seed: u64, loss: f64, burst: f64) -> Self {
        Self { state: seed, loss, burst, in_burst: false }
    }

    fn chance(&mut self) -> f64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (value ^ (value >> 31)) as f64 / u64::MAX as f64
    }

    fn next(&mut self) -> bool {
        if self.burst <= 1.0 {
            return self.chance() < self.loss;
        }
        let leave = 1.0 / self.burst;
        let enter = leave * self.loss / (1.0 - self.loss);
        let chance = self.chance();
        self.in_burst = if self.in_burst { chance >= leave } else { chance < enter };
        self.in_burst
    }
}

/// How long each lost source took to come back, in packets on the wire. `None` never did.
type Delays = Vec<Option<u64>>;

/// Share of all sources that were still missing after `deadline` packets.
fn residual(delays: &Delays, count: u64, deadline: u64) -> f64 {
    let missing = delays.iter().filter(|delay| delay.is_none_or(|delay| delay > deadline)).count();
    missing as f64 / count as f64
}

fn streaming(count: u64, every: usize, mut losses: Losses) -> Delays {
    let pool = Arc::new(MemoryPool::new(2048, 2048));
    let block = |sequence: u64| {
        let mut block = PooledBlock::new(Arc::clone(&pool));
        block[..2].copy_from_slice(&(PAYLOAD as u16).to_be_bytes());
        block[2..2 + PAYLOAD].fill(0);
        block[2..10].copy_from_slice(&sequence.to_be_bytes());
        block
    };
    let mut fec = AdaptiveFec::new(FecConfig::product_default());
    fec.transition_to_mode(FecMode::Streaming);
    fec.set_stream_every(every);
    let profile = WireProfile { epoch: 1, ..fec.wire_profile(1).expect("protected") };
    let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
    let (mut wire_time, mut recovered) = (0u64, Vec::new());
    let mut lost_at = std::collections::HashMap::new();
    let mut delays = Vec::new();
    for sequence in 0..count {
        let length = 2 + PAYLOAD;
        if losses.next() {
            lost_at.insert(sequence, wire_time);
        } else {
            let meta = WirePacketMeta { profile, sequence, repair: None };
            receiver
                .receive_source_symbol(meta, block(sequence), length, &mut recovered)
                .expect("source");
        }
        wire_time += 1;
        let symbol = Some(block(sequence));
        let source = FecPacket::from_pooled_blocks(
            sequence,
            symbol,
            length,
            true,
            None,
            0,
            Arc::clone(&pool),
        );
        if let Coded::Repair(repair) = fec.encode(source.expect("packet"), true) {
            if !losses.next() {
                let meta = WirePacketMeta { profile, sequence, repair: Some(repair.seq as u16) };
                let header = wire::encode_repair_header(meta).expect("header");
                let frame = [&header[..], repair.payload_slice().expect("symbol")].concat();
                receiver.receive_repair_symbol(&frame, &mut recovered).expect("repair");
                for packet in &recovered {
                    let payload = packet.payload_slice().expect("payload");
                    let id = u64::from_be_bytes(payload[..8].try_into().expect("number"));
                    let at = lost_at.remove(&id).expect("only lost sources come back, once");
                    delays.push(Some(wire_time - at));
                }
            }
            wire_time += 1;
        }
    }
    delays.extend(lost_at.values().map(|_| None));
    delays
}

/// The best that `depth` interleaved blocks of `sources` with `repairs` each can do.
fn ideal_block(count: u64, sources: u64, repairs: u64, depth: u64, mut losses: Losses) -> Delays {
    let mut delays = Vec::new();
    let mut wire_time = 0;
    for _ in 0..count.div_ceil(sources * depth) {
        let mut missing: Vec<Vec<u64>> = vec![Vec::new(); depth as usize];
        for index in 0..sources * depth {
            if losses.next() {
                missing[(index % depth) as usize].push(wire_time);
            }
            wire_time += 1;
        }
        let mut arrived = vec![0; depth as usize];
        for index in 0..repairs * depth {
            let block = (index % depth) as usize;
            if !losses.next() {
                arrived[block] += 1;
                if arrived[block] == missing[block].len() {
                    delays.extend(missing[block].drain(..).map(|at| Some(wire_time - at)));
                }
            }
            wire_time += 1;
        }
        delays.extend(missing.iter().flatten().map(|_| None));
    }
    delays
}

const COUNT: u64 = 8_000;
/// Four packets, in percent. A difference below that is chance.
const NOISE: f64 = 0.05;

/// Why no block code is offered: while an application still waits, the sliding window recovers
/// more independent losses than the best possible block of any size at the same overhead.
#[test]
fn the_sliding_window_beats_every_ideal_block_within_a_short_wait() {
    for (loss, every) in [(0.05, 8u64), (0.10, 4)] {
        let delays = streaming(COUNT, every as usize, Losses::new(7, loss, 1.0));
        for deadline in [24, 64] {
            let ours = residual(&delays, COUNT, deadline) * 100.0;
            for sources in [8, 16, 32, 64, 128, 1024] {
                for depth in [1, 2, 4] {
                    let losses = Losses::new(7, loss, 1.0);
                    let block = ideal_block(COUNT, sources, sources / every, depth, losses);
                    let block = residual(&block, COUNT, deadline) * 100.0;
                    assert!(
                        ours < block + NOISE,
                        "{loss} loss after {deadline}: {ours:.3}%, block of {sources} x {depth} {block:.3}%"
                    );
                }
            }
        }
    }
}
