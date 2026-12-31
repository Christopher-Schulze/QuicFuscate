//! Cost of FEC per packet: a clean link, a protected sender and a receiver under
//! loss.
//!
//! Run with: `bun scripts/qf.js bench fec` or
//! `cargo bench --features benches --bench fec_pipeline`.

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use quicfuscate::fec::wire::{self, WireFecReceiver, WirePacketMeta, WireProfile};
use quicfuscate::fec::{AdaptiveFec, Coded, FecConfig, FecMode, FecPacket};
use quicfuscate::optimize::{global_pool, MemoryPool, PooledBlock};
use std::sync::Arc;

const PACKET_LEN: usize = 1300;
const SYMBOL_LEN: usize = wire::SOURCE_LENGTH_LEN + PACKET_LEN;

/// One source symbol as the connection codes it.
fn symbol(id: u64, pool: &Arc<MemoryPool>) -> PooledBlock {
    let mut block = PooledBlock::new(Arc::clone(pool));
    block[..wire::SOURCE_LENGTH_LEN].copy_from_slice(&(PACKET_LEN as u16).to_be_bytes());
    // The first bytes name the packet, so no two of a stream are equal.
    block[wire::SOURCE_LENGTH_LEN..SYMBOL_LEN].fill(id as u8);
    block[wire::SOURCE_LENGTH_LEN..][..8].copy_from_slice(&id.to_be_bytes());
    block
}

fn source(id: u64, pool: &Arc<MemoryPool>) -> FecPacket {
    let block = Some(symbol(id, pool));
    FecPacket::from_pooled_blocks(id, block, SYMBOL_LEN, true, None, 0, Arc::clone(pool))
        .expect("source packet")
}

fn protected_sender(every: usize) -> AdaptiveFec {
    let mut fec = AdaptiveFec::new(FecConfig::product_default());
    fec.transition_to_mode(FecMode::Streaming);
    fec.set_stream_every(every);
    fec
}

fn send(c: &mut Criterion) {
    let pool = global_pool();
    let mut group = c.benchmark_group("fec_send");
    group.throughput(Throughput::Bytes(PACKET_LEN as u64));
    for (name, every) in
        [("clean_link", None), ("one_repair_per_16", Some(16)), ("one_repair_per_source", Some(1))]
    {
        let mut fec =
            every.map_or_else(|| AdaptiveFec::new(FecConfig::product_default()), protected_sender);
        let packet = source(0, &pool);
        let mut id = 0;
        group.bench_function(name, |b| {
            b.iter(|| {
                let mut packet = packet.clone();
                packet.id = id;
                id += 1;
                black_box(fec.encode(packet, true));
            });
        });
    }
    group.finish();
}

/// What a receiver gets of a protected stream.
enum Received {
    Source(WirePacketMeta),
    Repair(Vec<u8>),
}

/// A stream with one repair for `every` sources that loses every `lost`-th source.
fn stream(count: u64, every: usize, lost: u64) -> Vec<Received> {
    let pool = global_pool();
    let mut fec = protected_sender(every);
    let profile = WireProfile { epoch: 1, ..fec.wire_profile(1).expect("protected sender") };
    let mut stream = Vec::new();
    for sequence in 0..count {
        if sequence % lost != lost - 1 {
            stream.push(Received::Source(WirePacketMeta { profile, sequence, repair: None }));
        }
        if let Coded::Repair(repair) = fec.encode(source(sequence, &pool), true) {
            let meta = WirePacketMeta { profile, sequence, repair: Some(repair.seq as u16) };
            let header = wire::encode_repair_header(meta).expect("repair header");
            stream.push(Received::Repair(
                [&header[..], repair.payload_slice().expect("repair symbol")].concat(),
            ));
        }
    }
    stream
}

/// Receive one stream and show every result to `seen`.
fn run_receiver(stream: &[Received], pool: &Arc<MemoryPool>, mut seen: impl FnMut(&[FecPacket])) {
    let mut receiver = WireFecReceiver::new(Arc::clone(pool));
    let mut recovered = Vec::new();
    for received in stream {
        let report = match received {
            Received::Source(meta) => receiver.receive_source_symbol(
                *meta,
                symbol(meta.sequence, pool),
                SYMBOL_LEN,
                &mut recovered,
            ),
            Received::Repair(frame) => receiver.receive_repair_symbol(frame, &mut recovered),
        };
        black_box(report.expect("valid symbol"));
        seen(&recovered);
    }
}

/// A receiver that recovers nothing would be the fastest one. Before anything is timed, every
/// lost packet must come back exactly once with its own bytes.
fn require_recovery(stream: &[Received], count: u64, lost: u64, pool: &Arc<MemoryPool>) {
    let mut missing: Vec<u64> = (0..count).filter(|sequence| sequence % lost == lost - 1).collect();
    run_receiver(stream, pool, |recovered| {
        for packet in recovered {
            let payload = packet.payload_slice().expect("recovered packet");
            let id = u64::from_be_bytes(payload[..8].try_into().expect("packet name"));
            assert_eq!(payload, &symbol(id, pool)[wire::SOURCE_LENGTH_LEN..SYMBOL_LEN]);
            let position = missing.iter().position(|sequence| *sequence == id);
            missing.remove(position.expect("only lost packets come back, and only once"));
        }
    });
    assert_eq!(missing, [0; 0], "lost packets that never came back");
}

fn receive(c: &mut Criterion) {
    const SOURCES: u64 = 320;
    let pool = global_pool();
    let mut group = c.benchmark_group("fec_receive");
    group.throughput(Throughput::Elements(SOURCES));
    for (name, every, lost) in [("nothing_lost", 16, u64::MAX), ("one_in_ten_lost", 4, 10)] {
        let stream = stream(SOURCES, every, lost);
        require_recovery(&stream, SOURCES, lost, &pool);
        group.bench_function(name, |b| {
            b.iter(|| run_receiver(&stream, &pool, |_| {}));
        });
    }
    group.finish();
}

criterion_group!(fec_pipeline, send, receive);
criterion_main!(fec_pipeline);
